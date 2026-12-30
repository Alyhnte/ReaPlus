# ReaPlus-Werkzeugreferenz

> Diese Datei wird automatisch erzeugt; nicht manuell bearbeiten. Quelle: die
> echte MCP-Oberfläche des kompilierten Servers (`dist/server.js`). Zur Neuerzeugung:
> `npm run build && node scripts/generate-tool-reference.mjs`

## Zusammenfassung

- Server: `rea-plus` 0.26.0
- Werkzeuge gesamt: 328
- Ressourcen gesamt: 2
- Prompts gesamt: 7
- Werkzeuge mit outputSchema: 326
- Werkzeuge mit annotations: 328

## Werkzeuge

### `close_target`

Release the binary target (and its radare2 process) held by a session.

- Eingabefelder:
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
- outputSchema: vorhanden (Felder: `closed`, `session_id`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_attach`

Attach by pid, or, on a frida session, connect to a listening Frida Gadget (gadget host:port) or a running mobile package on USB (usb + package). cdb and x64dbg pause on attach (break_on_entry=false resumes); frida cannot suspend, so the target keeps running and the reply says so. The target keeps running after debug_close.

- Eingabefelder:
  - `auto_analyze` (boolean, optional) — Run x64dbg auto-analysis after attaching (slower).
  - `break_on_entry` (boolean, optional) — Pause the debuggee right after attaching.
  - `gadget` (string, optional) — Frida Gadget listen address host:port. For targets that cannot be attached by pid.
  - `package` (string, optional) — Process or mobile package name. Defaults to Gadget. Required with usb.
  - `pid` (integer, optional) — Live process id. Required unless gadget or usb is set.
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
  - `usb` (boolean, optional) — Use the USB Frida device (phone or tablet) instead of a host:port Gadget.
- outputSchema: vorhanden (Felder: `architecture`, `attached`, `engine`, `entry_point`, `mode`, `module_base`, `module_entry`, `path`, `pid`, `session_id`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_breakpoint`

Set, remove, or list breakpoints. address: hex, decimal, module!export, or an engine expression. Default type: software (cdb, x64dbg), hardware_execute (frida, its only type, main thread, 4 slots). condition: cdb uses MASM (@rcx==0x32), frida JavaScript over regs (parseInt(regs.rcx)===50), x64dbg its own expressions. size applies to data breakpoints.

- Eingabefelder:
  - `action` (enum, optional)
  - `address` (string | number, optional) — Required for set/remove; ignored for list.
  - `condition` (string, optional) — Break condition expression (set only).
  - `log_text` (string, optional) — Log text on hit (set only).
  - `name` (string, optional) — Breakpoint name (set only).
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
  - `size` (number | number | number | number, optional) — Watched bytes for hardware_read/write/access (default 1).
  - `type` (enum, optional)
- outputSchema: vorhanden
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_callstack`

Read the current thread's call stack (address, module, function per frame).

- Eingabefelder:
  - `max_frames` (integer, optional) — Max frames returned (default 50).
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
- outputSchema: vorhanden (Felder: `frames`, `session_id`, `threadId`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `debug_close`

Close the session's debug target (cdb, frida or x64dbg). Launched targets are stopped; attached targets are detached and left running. Breakpoints are removed first.

- Eingabefelder:
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
- outputSchema: vorhanden (Felder: `closed`, `session_id`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_code`

Live code: disassemble at an address (default: the stopped instruction pointer), assemble one instruction into memory (cdb and x64dbg), or run until an address. Requires confirm:true.

- Eingabefelder:
  - `action` (enum, erforderlich)
  - `address` (string | number, optional) — Address as hex ("0x140001000"), decimal, or an engine expression ("cip").
  - `confirm` (boolean, optional) — Must be true or the tool returns confirmation_required and does not touch the debuggee.
  - `count` (integer, optional) — Instruction count for disassemble (default 12).
  - `instruction` (string, optional) — Single instruction for assemble.
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
- outputSchema: vorhanden
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_continue`

Resume the debuggee until the next breakpoint or exit. reason=running means no stop arrived within timeout_ms and the target is still running (use debug_wait or debug_pause). wait=false returns at once. Stops are also posted to events_pull.

- Eingabefelder:
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
  - `timeout_ms` (integer, optional) — How long to wait for a stop.
  - `wait` (boolean, optional) — Block until a stop (default true).
- outputSchema: vorhanden (Felder: `address`, `reason`, `session_id`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_memory`

Live process memory: read, search, or dump. Requires confirm:true. Without it the call returns confirmation_required and does not touch the debuggee.

- Eingabefelder:
  - `action` (enum, erforderlich)
  - `address` (string | number, optional) — Read/dump address.
  - `confirm` (boolean, optional) — Must be true or the tool returns confirmation_required and does not touch the debuggee.
  - `length` (integer, optional) — Search length in bytes. Default: the whole main module without start_address, else 4096.
  - `max_results` (integer, optional)
  - `pattern` (string, optional) — Search pattern. Hex bytes, or ascii when search_type is ascii.
  - `search_type` (enum, optional)
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
  - `size` (integer, optional) — Byte count for read (default 64) or dump (default 256).
  - `start_address` (string | number, optional) — Address as hex ("0x140001000"), decimal, or an engine expression ("cip").
- outputSchema: vorhanden
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `debug_modules`

Modules and symbols of the live target. list: loaded modules. exports: exports of `module` matching `filter` (* wildcard). resolve: `symbol` as module!name to an address. symbol: which module and symbol an `address` belongs to.

- Eingabefelder:
  - `action` (enum, optional)
  - `address` (string | number, optional) — Address for symbol.
  - `filter` (string, optional) — Name pattern with * wildcards.
  - `limit` (integer, optional) — Max rows (default 200).
  - `module` (string, optional) — Module name for exports.
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
  - `symbol` (string, optional) — module!name for resolve.
- outputSchema: vorhanden
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `debug_open`

Open a PE target for live debugging on this session's debug engine (cdb, frida or x64dbg). Auto-detects x86/x64. With break_on_entry the debuggee stays paused: x64dbg on the entry point, cdb on the loader breakpoint (first debug_continue reaches the entry), frida suspended.

- Eingabefelder:
  - `auto_analyze` (boolean, optional) — Run x64dbg auto-analysis after loading (slower). x64dbg only.
  - `break_on_entry` (boolean, optional) — Stop at the entry point after loading.
  - `command_line_args` (string, optional) — Command line arguments for the debuggee.
  - `path` (string, erforderlich) — Filesystem path of the PE binary to debug.
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
- outputSchema: vorhanden (Felder: `architecture`, `attached`, `engine`, `entry_point`, `mode`, `module_base`, `module_entry`, `opened`, `path`, `pid`, `session_id`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_pause`

Asynchronously break a running debuggee. Idempotent when already paused.

- Eingabefelder:
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
- outputSchema: vorhanden (Felder: `address`, `reason`, `session_id`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_plugin`

Dump and anti-debug helpers. status: what is available (and Scylla/ScyllaHide files on x64dbg). dump: write the main module from memory to output_path with section headers unmapped; imports are not rebuilt. hide: clear the PEB debugger flags (cdb) or run x64dbg hide; frida is not a debugger and reports capability_unsupported. Requires confirm:true.

- Eingabefelder:
  - `action` (enum, erforderlich)
  - `confirm` (boolean, optional) — Must be true or the tool returns confirmation_required and does not touch the debuggee.
  - `output_path` (string, optional) — File written by dump.
  - `overwrite` (boolean, optional) — Allow dump to replace an existing file.
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
- outputSchema: vorhanden
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_registers`

Read debuggee registers (general + flags; segment/debug optionally).

- Eingabefelder:
  - `include_debug` (boolean, optional) — Include debug registers.
  - `include_segment` (boolean, optional) — Include segment registers.
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
- outputSchema: vorhanden (Felder: `debug`, `flags`, `general`, `segment`, `session_id`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `debug_state`

Report live debug state (running/paused/terminated + pause reason) and the open target, if any.

- Eingabefelder:
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
- outputSchema: vorhanden
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `debug_step`

Single-step the debuggee (into or over calls) and report the new location.

- Eingabefelder:
  - `count` (integer, optional) — Steps to take (default 1).
  - `kind` (enum, optional)
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
- outputSchema: vorhanden (Felder: `address`, `disassembly`, `function`, `kind`, `module`, `registers`, `session_id`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_thread`

Live threads: list, select, freeze, thaw, or read one thread's context. The id is the value returned by list (cdb index, x64dbg/frida OS thread id). Requires confirm:true. Frida has no suspend or switch API.

- Eingabefelder:
  - `action` (enum, erforderlich)
  - `confirm` (boolean, optional) — Must be true or the tool returns confirmation_required and does not touch the debuggee.
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
  - `thread_id` (integer, optional)
- outputSchema: vorhanden
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_time`

Checkpoint snapshot, the checkpoint timeline, and rewind of one checkpoint. A checkpoint is the active thread's registers, the thread list, the code window at the instruction pointer, the stack window, and any memory_regions given; rewind writes those back. Requires confirm:true.

- Eingabefelder:
  - `action` (enum, erforderlich)
  - `checkpoint_id` (string, optional)
  - `confirm` (boolean, optional) — Must be true or the tool returns confirmation_required and does not touch the debuggee.
  - `memory_regions` (object[], optional) — Data to capture too (globals, heap objects).
  - `memory_size` (integer, optional) — Bytes captured at the instruction pointer (default 64).
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
  - `stack_size` (integer, optional) — Bytes captured at the stack pointer (default 256, 0 skips).
- outputSchema: vorhanden
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_wait`

Wait for the next stop of a running debuggee without resuming a stopped one. Returns reason=running if none arrives within timeout_ms; an already stopped target is reported at once.

- Eingabefelder:
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
  - `timeout_ms` (integer, optional) — Wait window (default 10000).
- outputSchema: vorhanden (Felder: `address`, `reason`, `session_id`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `debug_watch`

Who touches this address: arm a hardware data breakpoint, resume, record up to max_hits accesses (instruction after the access, symbol, thread, stack, new value), resume after each, then remove it. Leaves the target running unless it stopped for something else. Requires confirm:true.

- Eingabefelder:
  - `access` (enum, optional) — Default write.
  - `address` (string | number, erforderlich) — Watched address (size-aligned).
  - `confirm` (boolean, optional) — Must be true; otherwise confirmation_required.
  - `max_hits` (integer, optional) — Stop after this many hits (default 5).
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
  - `size` (number | number | number | number, optional) — Watched bytes (default 4).
  - `timeout_ms` (integer, optional) — Observation window (default 5000).
- outputSchema: vorhanden (Felder: `access`, `address`, `ended`, `engine`, `hits`, `session_id`, `size`, `target_state`, `total_hits`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `disassemble`

Disassemble instructions at an address (linear, `count` ops) or a whole function. Defaults to the entry function.

- Eingabefelder:
  - `address` (string | number, optional) — Target address as hex ("0x400200"), decimal, or flag name ("entry0").
  - `count` (integer, optional) — Max ops (default 32 at an address; a function is listed whole unless given).
  - `function` (string, optional) — Function name or address, e.g. "entry0".
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
- outputSchema: vorhanden (Felder: `count`, `location`, `ops`, `session_id`, `text`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `dump`

Read raw bytes at an address as hexdump text or a JSON byte array.

- Eingabefelder:
  - `address` (string | number, erforderlich) — Target address as hex ("0x400200"), decimal, or flag name ("entry0").
  - `format` (enum, optional)
  - `length` (integer, optional) — Bytes to read (default 128).
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
- outputSchema: vorhanden (Felder: `address`, `bytes`, `format`, `length`, `session_id`, `text`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `events_pull`

Pull events stored for one application session since a sequence number. This does not subscribe to push notifications.

- Eingabefelder:
  - `after` (integer, optional) — Return events with seq greater than this.
  - `limit` (integer, optional)
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
- outputSchema: vorhanden (Felder: `events`, `retainedFrom`, `session_id`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `explain`

Short Turkish explanation of an assembly window: what the region does, where it jumps, and which calls notify the user or the system. Pass instructions already disassembled, or a session_id. A live debug session is read only when confirm is true. Call this when the user asks what the assembly means.

- Eingabefelder:
  - `address` (string | number, optional) — Address to disassemble when instructions are omitted.
  - `confirm` (boolean, optional) — Required only when explain itself disassembles a live debug session. Pasted instructions skip this.
  - `count` (integer, optional) — How many instructions to read (default 16).
  - `instructions` (object[], optional) — Already fetched ops. When set, the debugger is not called.
  - `session_id` (string, optional) — Application session id. Not an MCP protocol session.
- outputSchema: vorhanden (Felder: `atlamalar`, `bildirimler`, `cagrilar`, `dil`, `gosterilen`, `kaynak`, `komut_sayisi`, `ozet`, `satirlar`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `get_cfg`

Control-flow graph of a function as JSON and/or Graphviz DOT. Defaults to the entry function.

- Eingabefelder:
  - `address` (string | number, optional) — Target address as hex ("0x400200"), decimal, or flag name ("entry0").
  - `format` (enum, optional)
  - `function` (string, optional) — Function name or address, e.g. "entry0".
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
- outputSchema: vorhanden (Felder: `dot`, `function`, `json`, `location`, `session_id`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `health`

Report bridge liveness. Does not touch a debugger engine.

- Eingabefelder: keine
- outputSchema: vorhanden (Felder: `name`, `protocol`, `sessions`, `status`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `open_target`

Open a binary target for static analysis in a radare2 session. Only mode 'static' is supported; anything else is a capability error. Requires r2 on PATH.

- Eingabefelder:
  - `mode` (string, optional) — Analysis mode. Only "static" is supported.
  - `path` (string, erforderlich) — Filesystem path of the binary to analyze.
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
- outputSchema: vorhanden (Felder: `engine`, `mode`, `opened`, `path`, `session_id`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `prerequisites`

Check the programs Conduit uses (radare2, x64dbg, cdb, Python, Frida, Graphviz, ScyllaHide). Missing ones include a download URL and where to put the files. The bridge does not download them. Call this when a tool is missing or before choosing an engine.

- Eingabefelder: keine
- outputSchema: vorhanden (Felder: `araclar`, `ozet`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=true, readOnlyHint=true)

### `reaplus_adb_app_info`

Installed app on a device (read-only): version, APK paths incl. splits, pid, debuggable, permission states.

- Eingabefelder:
  - `paket` (string, erforderlich)
  - `seri` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_devices`

List of connected devices (bounded paging).

- Eingabefelder:
  - `limit` (integer, optional)
  - `offset` (integer, optional)
- outputSchema: vorhanden (Felder: `arac`, `cihazTurleri`, `cihazlar`, `limit`, `offset`, `ok`, `toplam`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_install`

Install an APK on a connected device (adb install -r). Changes the device.

- Eingabefelder:
  - `apk_path` (string, erforderlich)
  - `seri` (string, optional)
- outputSchema: vorhanden (Felder: `apk`, `arac`, `ok`, `sonuc`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_logcat`

Device logcat: newest lines by default (offset reads from the start); filter by package, pid or level.

- Eingabefelder:
  - `offset` (integer, optional)
  - `paket` (string, optional)
  - `pid` (integer, optional)
  - `satir` (integer, optional)
  - `seri` (string, optional)
  - `seviye` (enum, optional)
- outputSchema: vorhanden (Felder: `arac`, `offset`, `ok`, `pid`, `satirlar`, `toplam_satir`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_ls`

List a remote directory via adb shell ls (bounded paging).

- Eingabefelder:
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, erforderlich)
  - `seri` (string, optional)
- outputSchema: vorhanden (Felder: `arac`, `girdiler`, `limit`, `offset`, `ok`, `toplam`, `yol`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_packages`

List of installed packages (scope + bounded paging).

- Eingabefelder:
  - `filtre` (string, optional)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `scope` (enum, optional)
  - `seri` (string, optional)
- outputSchema: vorhanden (Felder: `arac`, `limit`, `offset`, `ok`, `paketler`, `scope`, `toplam`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_pull`

Run adb pull into a local file (REA_ADB_BIN or adb on PATH).

- Eingabefelder:
  - `out` (string, erforderlich)
  - `remote` (string, erforderlich)
  - `seri` (string, optional)
- outputSchema: vorhanden (Felder: `arac`, `bayt`, `cikis`, `ok`, `uzak`, `yerel`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_screencap`

Save a screenshot of the connected Android device to out.

- Eingabefelder:
  - `out` (string, erforderlich)
  - `seri` (string, optional)
- outputSchema: vorhanden (Felder: `arac`, `bayt`, `ok`, `yol`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_afl_fuzz`

Fuzz a program with AFL++. EXECUTES THE TARGET. Accepts a C/C++ source file (compiled with afl-cc) or a Linux ELF (QEMU mode); uses local afl-fuzz or the aflplusplus/aflplusplus Docker image. Returns the saved crash inputs. REAFZ test targets run in the built-in mutator.

- Eingabefelder:
  - `args` (string[], optional) — Target arguments; @@ is replaced by the input file (default: stdin)
  - `path` (string, erforderlich)
  - `seconds` (integer, optional)
  - `seeds` (string, optional) — Seed file or folder
- outputSchema: vorhanden (Felder: `arac`, `crashes`, `engine`, `execs_done`, `hangs`, `ok`, `paths_found`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_analysis_settings`

Effective analysis settings from the real env parsers (per-section errors, no silent defaults).

- Eingabefelder: keine
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_analysis_settings_validate`

Validate proposed setting changes with the real parsers (never mutates process.env).

- Eingabefelder:
  - `changes` (object, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_axml_inspect`

[FAST OFFLINE, NO JAVA] Pure-TS Android Binary XML (AXML) and resources.arsc decoder from APK, raw AndroidManifest.xml or raw resources.arsc.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_dinamik_recete`

Android dynamic-analysis recipe for an APK: real package name, host tool/AVD/device probe. Nothing is run on the device.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `ok`, `recete`, `yoklama`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_android_forensics_inspect`

Inspect Android .ab backup archives (zlib TAR) and offline Android bugreports (sections, services, crashes) without adb.

- Eingabefelder:
  - `limit` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_jni`

Extract static JNI bindings from native source text (offline).

- Eingabefelder:
  - `dosya` (string, optional)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `text` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_jni_map`

[FAST OFFLINE, NO JAVA] Pure-TS APK/DEX ACC_NATIVE <-> embedded .so ELF JNI bridge mapper (Java_* matches, JNI_OnLoad dynamic libs, orphan exports, security posture classes).

- Eingabefelder:
  - `max_dex_classes` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_manifest_audit`

Manifest risk list for an APK: exported components, deep links, network security config, cleartext, debuggable, backup.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_recete_dogrula`

Dry-run validation of an Android dynamic-analysis recipe.

- Eingabefelder:
  - `text` (string, erforderlich) — Recipe JSON from reaplus_android_dinamik_recete
- outputSchema: vorhanden (Felder: `adim_sayisi`, `arac`, `ok`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_angr_explore`

Symbolically explore a program. Real binaries run through angr (needs Python with angr; set REA_ANGR_PYTHON to pick the interpreter) with optional find/avoid addresses; REAVM test programs run in the built-in interpreter.

- Eingabefelder:
  - `avoid` (string, optional)
  - `find` (string, optional)
  - `path` (string, erforderlich)
  - `timeout_sec` (integer, optional)
- outputSchema: vorhanden (Felder: `arac`, `arch`, `constraints`, `engine`, `entry`, `found_stdin`, `ok`, `paths`, `stashes`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_anti_analysis_scan`

[FAST OFFLINE] Detect Anti-Debug (PEB/NtQuery/ptrace/TracerPid), Anti-Frida, Anti-VM/Sandbox (VMware/VBox/KVM/CPUID/RDTSC) and Anti-Root/Jailbreak indicators with offsets and score.

- Eingabefelder:
  - `max_bytes` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_aot_detect`

NativeAOT signals scanned in the PE (b64dosya or path).

- Eingabefelder:
  - `b64dosya` (string, optional)
  - `metin` (string, optional)
  - `path` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_aot_objc`

ObjC message syntax in text or a binary (path).

- Eingabefelder:
  - `path` (string, optional)
  - `text` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_aot_profile`

AOT/ObjC/Swift string scan of the binary plus the CLR runtime header when the PE COM directory points at a COR20 header. major, minor, flags, and entryPoint come from that header. iskelet stays true because ObjC and Swift remain string scans.

- Eingabefelder:
  - `b64dosya` (string, optional)
  - `metin` (string, optional)
  - `path` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_aot_swift`

Swift mangled symbols in text or a binary (path).

- Eingabefelder:
  - `path` (string, optional)
  - `text` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_api_hash_emu`

[FAST OFFLINE] 180+ Win32/NTAPI hash resolver (ROR13/ROR7/DJB2/FNV1a/CRC32/SDBM) + isolated gas-limited pure-TS x86/x64 decryptor micro-emulator.

- Eingabefelder:
  - `hex_code` (string, optional)
  - `max_steps` (integer, optional)
  - `mode` (enum, optional)
  - `names` (string[], optional)
  - `offset` (integer, optional)
  - `path` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apk_diff`

Diff two APKs: permissions, components, DEX classes/methods, native libs, files and signer certificates.

- Eingabefelder:
  - `a` (string, erforderlich)
  - `b` (string, erforderlich)
  - `limit` (integer, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apk_signature`

APK signature schemes v1/v2/v3/v3.1, signer certificate SHA-256 and Janus/layout anomalies. Reads structure only; does NOT cryptographically verify (use apksigner).

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apk_splits`

Read split APK roles and zip entry counts from a directory. Does not run apktool.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `apkler`, `arac`, `dizin`, `ok`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apktool_build`

Rebuild an APK from a decoded directory. The output is UNSIGNED (sign before installing).

- Eingabefelder:
  - `dir` (string, erforderlich)
  - `out` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `ciktiApk`, `ok`, `proje`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_caps`

Check whether apktool is available.

- Eingabefelder: keine
- outputSchema: vorhanden (Felder: `aapt2`, `aapt2Tamam`, `apktool`, `arac`, `ok`, `surumGozlem`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_decode`

APK decode (resources + smali). Overwrites an existing out directory (-f).

- Eingabefelder:
  - `apk_path` (string, erforderlich)
  - `frame_dir` (string, optional)
  - `out` (string, erforderlich)
- outputSchema: vorhanden (Felder: `apk`, `arac`, `ciktiDir`, `ok`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_framework`

Install a framework APK (system package id). App APKs are refused unless frame_dir isolates the install.

- Eingabefelder:
  - `frame_dir` (string, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `apk`, `arac`, `frame_dir`, `ok`, `paket_kimligi`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_info`

Versions of the installed apktool and aapt2.

- Eingabefelder: keine
- outputSchema: vorhanden (Felder: `aapt2`, `arac`, `ok`, `surum`, `surumGozlem`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_resources`

List apktool res/values locale tables with bounded paging.

- Eingabefelder:
  - `limit` (integer, optional)
  - `locale` (string, optional)
  - `offset` (integer, optional)
  - `projeDir` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_app_graph`

Project an application graph from supplied nodes/edges JSON (bounded).

- Eingabefelder:
  - `text` (string, erforderlich) — JSON {nodes: [{id, kind?}], edges: [{from, to, kind?}]} or {sources: [name]}
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apple_bundle`

Layout of an Apple .app bundle.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apple_macho`

Mach-O sihir + dyld listesi.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apple_plist`

Read the keys of an Info.plist.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_archive_extract`

Extract one entry from an APK/HAP/IPA/VSIX/wheel/ZIP to a new path (zip-slip safe, never overwrites).

- Eingabefelder:
  - `entry` (string, erforderlich)
  - `out` (string, erforderlich)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=true, readOnlyHint=false)

### `reaplus_artifact_query`

[ZERO-LOSS MEMORY] Filter, grep, paginate, or cluster ('cluster') SHA-256 verified retained artifacts.

- Eingabefelder:
  - `artifact_id` (string, erforderlich)
  - `artifact_ids` (string[], optional)
  - `grep` (string, optional)
  - `imported_node_id` (string, optional)
  - `key` (string, optional)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `path_prefix` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_asar_extract`

Extract an Electron ASAR (one entry to a file, or everything into a new directory); traversal and links are skipped.

- Eingabefelder:
  - `entry` (string, optional)
  - `out` (string, erforderlich)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=true, readOnlyHint=false)

### `reaplus_auditlog_inspect`

Parse an auditd text log offline: record types and counts, events grouped by serial (syscall, uid, auid, exe, argv, paths, success) and timestamps.

- Eingabefelder:
  - `limit` (integer, optional) — Events returned (default 50)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `dosya`, `ok`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_authenticode_verify`

Verify Authenticode validity incl. catalog signatures and certificate chain (Windows Get-AuthenticodeSignature).

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `dosya`, `gecerli`, `ok`, `signature_type`, `status`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_autopilot`

[START HERE / AUTO-PILOT] Autonomous single-call offline triage across 25+ file, archive, mobile, firmware, ML, Web3, game, crash, and directory scenarios. Runs all safe offline tools at 0 extra LLM tokens, correlates a 0-100 risk score, recommends Top-K MoE experts, and raises structured needs_agent_decision escalations only when agent reasoning or permission is needed.

- Eingabefelder:
  - `goal` (string, optional)
  - `include_evidence` (boolean, optional)
  - `max_dir_targets` (integer, optional)
  - `path` (string, erforderlich)
  - `svd_xml` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_beam_inspect`

Inspect an Erlang BEAM file offline: FOR1/BEAM chunk table with truncation flag.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `dosya`, `ok`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_behavior_full`

One behaviour report from API events (and optional network events).

- Eingabefelder:
  - `api` (string, erforderlich) — JSON array of {api, args?, zaman?} or {no: syscall number, zaman?}
  - `net` (string, optional) — JSON array of {kaynak, zaman, detay}
- outputSchema: vorhanden (Felder: `bulgular`, `cizelge`, `ok`, `ozet`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_behavior_timeline`

Sort behaviour events by time and summarize them per source.

- Eingabefelder:
  - `olaylar` (string, erforderlich) — JSON array of {kaynak: "api"|"syscall"|"net"|"dosya"|"process", zaman: number or ISO time, detay: text}
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_best_motor`

Pick the best engine for a target type (pe, elf, macho, apk, dex, wasm, evm, firmware, browser) from the candidates, by a fixed score table. Unknown engine names are rejected.

- Eingabefelder:
  - `adaylar` (string[], erforderlich) — Candidate engine names, e.g. ["ghidra","ida"]
  - `tip` (string, erforderlich) — Target type, e.g. pe
- outputSchema: keine
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_binary_gadgets`

Scan the executable sections of an x86/x86-64 ELF or PE for ROP/JOP gadgets (filter, paging).

- Eingabefelder:
  - `filtre` (string, optional)
  - `limit` (integer, optional)
  - `max_insns` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_binary_hardening`

Cross-format (PE/ELF/Mach-O) mitigations, 0-100 score, risks, adjustable table budget.

- Eingabefelder:
  - `max_table_entries` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_bindiff_fonksiyonlar`

Functions of a PE/ELF file with address, size and hash (boundaries from .pdata or ELF symbols, else ret bytes).

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `bicim`, `dosya`, `fonksiyonlar`, `istatistik`, `ok`, `sayi`, `sembollu`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_bindiff_karsilastir`

Function-level diff of two PE/ELF builds: added, removed, changed and identical functions (.pdata or symbol boundaries).

- Eingabefelder:
  - `new_path` (string, optional)
  - `old_path` (string, optional)
  - `text` (string, optional) — Alternative: JSON {"eski": path, "yeni": path}
- outputSchema: vorhanden (Felder: `arac`, `aynen`, `cikarilan`, `degisen`, `eklenen`, `eski`, `istatistik`, `ok`, `ozet`, `yeni`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_browser_caps`

Check whether a browser is available for the browser tools.

- Eingabefelder: keine
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_click`

Open a page, click a selector, return the post-click state; optional screenshot (out).

- Eingabefelder:
  - `max_chars` (integer, optional)
  - `out` (string, optional)
  - `selector` (string, erforderlich)
  - `url` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_compare`

Compare offline HAR captures or PNG screenshots (region diff + optional diff image).

- Eingabefelder:
  - `a` (string, erforderlich)
  - `b` (string, erforderlich)
  - `diff_image_path` (string, optional)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `regions` (object[], optional)
  - `threshold` (integer, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_browser_har_import`

HAR import (offline summary + retained paging).

- Eingabefelder:
  - `detail` (enum, optional)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_nav`

Open a page: title, final URL, capped HTML; optional screenshot (out). Uses REA_CDP_URL when set, else headless Chromium.

- Eingabefelder:
  - `max_chars` (integer, optional)
  - `out` (string, optional)
  - `url` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_scenario`

Run goto/click/type/wait steps in one browser session. text: JSON array of {action,target,value,ms} or {steps,dryRun}.

- Eingabefelder:
  - `text` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_shot`

Save a full-page screenshot of a URL to out.

- Eingabefelder:
  - `out` (string, erforderlich)
  - `url` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_targets`

List CDP targets from the configured endpoint (no browser launch).

- Eingabefelder: keine
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_byte_entropy`

Sliding-window Shannon entropy, chi-square randomness, per-section entropy, and packed/encrypted region detection.

- Eingabefelder:
  - `path` (string, erforderlich)
  - `threshold` (number, optional)
  - `window_size` (integer, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_capability_matrix`

[FAST OFFLINE] CAPA-Lite behavioral & MITRE ATT&CK engine: correlates PE/ELF/Mach-O/APK APIs, permissions, crypto & anti-analysis into 35+ multi-indicator techniques.

- Eingabefelder:
  - `max_bytes` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_case`

Case file per target: add findings with severity, code, test and artifact_id evidence; then show, bundle (evidence bundle), ledger (obligations) or report (Markdown).

- Eingabefelder:
  - `action` (enum, erforderlich)
  - `artifact_id` (string, optional) — art_ id of a retained tool result
  - `code` (string, optional)
  - `finding` (string, optional) — Finding title (add)
  - `note` (string, optional)
  - `severity` (enum, optional)
  - `target` (string, erforderlich) — Target file path or its SHA-256
  - `test` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, openWorldHint=false, readOnlyHint=false)

### `reaplus_config_suggest`

MCP client config for this server: absolute server path and the env variables of the given (or detected) engines.

- Eingabefelder:
  - `bulunan` (string[], optional) — Engine or env names; omit to probe this machine
- outputSchema: vorhanden (Felder: `snippet`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_console_yakala`

Console messages of a page, collected for sure_ms.

- Eingabefelder:
  - `sure_ms` (integer, optional) — Listening time, default 1000
  - `url` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_coverage`

Coverage ratio: examined items out of total.

- Eingabefelder:
  - `incelenen` (integer, erforderlich)
  - `toplam` (integer, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `kalan`, `ok`, `oran`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_append`

Append one crash event to a list and return the new list (details.olaylar) for the next call.

- Eingabefelder:
  - `olay` (string, erforderlich) — One event object as JSON
  - `olaylar` (string, erforderlich) — JSON array of {signal, pc, regs?: {name: value}, time?, note?}; [] to start
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_hint`

Root-cause hints for crash events: most frequent signal@pc, null dereference, poisoned registers, signal meaning.

- Eingabefelder:
  - `olaylar` (string, erforderlich) — JSON array of {signal, pc, regs?: {name: value}, time?, note?}
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_kayit_parse`

Parse a recorded crash log (text, or a single-line path): signal, threads, frames and register dump lines. Nothing is executed.

- Eingabefelder:
  - `text` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `ok`, `registerlar`, `sinyal`, `threadSayisi`, `threadler`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_ozet`

Short summary of a recorded crash log (text or path): signal, thread count, first frame of the crashed thread, register count.

- Eingabefelder:
  - `text` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `ilkFrame`, `ok`, `registerSayisi`, `sinyal`, `threadSayisi`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_timeline`

One line per crash event, sorted by time when every event has one.

- Eingabefelder:
  - `olaylar` (string, erforderlich) — JSON array of {signal, pc, regs?: {name: value}, time?, note?}
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crypto_constants`

[FAST OFFLINE] Findcrypt-style scanner for 20+ crypto tables/IVs (AES S-Box, ChaCha20, SHA-256/512, MD5, CRC32, Blowfish, DES, SM4, TEA/XTEA, Curve25519, Base64) with PE section/RVA mapping.

- Eingabefelder:
  - `max_bytes` (integer, optional)
  - `max_hits` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_cutter_caps`

Check whether Rizin/Cutter is available.

- Eingabefelder: keine
- outputSchema: vorhanden (Felder: `arac`, `motorlar`, `ok`, `pdc`, `surum`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_decompile`

Pseudo-code via rz-ghidra/pdc/radare2 pdc; falls back to disassembly (see kaynak).

- Eingabefelder:
  - `addr` (string, erforderlich)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `addr`, `arac`, `hedef`, `kaynak`, `kod`, `not`, `ok`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_disasm`

Rizin/Cutter disassembly at addr.

- Eingabefelder:
  - `addr` (string, erforderlich)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `addr`, `arac`, `hedef`, `ok`, `ops`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_funcs`

List the functions of a binary with Rizin/Cutter.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `fonksiyonlar`, `hedef`, `ok`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_strings`

[EXTERNAL] Cutter/rizin string list, paged (prefer reaplus_file_strings for fast offline strings).

- Eingabefelder:
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `hedef`, `offset`, `ok`, `strings`, `toplam`, `truncated`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_xrefs`

Cross-references to addr, via Rizin/Cutter.

- Eingabefelder:
  - `addr` (string, erforderlich)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `addr`, `arac`, `hedef`, `ok`, `xrefs`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_deb_inspect`

Inspect a Debian .deb package offline: ar members and control.tar file list. Does not extract or install.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `dosya`, `ok`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_devicetree_inspect`

Inspect a devicetree blob (DTB) offline: node names and properties with bounds checks.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `dosya`, `ok`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dex_search`

Java-free DEX search in an APK or .dex: classes, methods, strings, and bytecode xrefs (invoke / const-string).

- Eingabefelder:
  - `kind` (enum, optional)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, erforderlich)
  - `query` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_diff_match`

Function matching; a and b are JSON arrays of names or {name, sig?, body?}.

- Eingabefelder:
  - `a` (string, erforderlich)
  - `b` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_diff_summary`

Added/removed/changed names; a and b are JSON arrays of names or {name, sig?, body?}.

- Eingabefelder:
  - `a` (string, erforderlich)
  - `b` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_doctor_probe`

Which analysis engines are installed (env override, PATH, known folders) and how to install the missing ones. Runs nothing unless versions is true.

- Eingabefelder:
  - `engines` (string[], optional) — Engine names; omit for all
  - `versions` (boolean, optional) — Also run each engine's version command
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dos_com`

Detect whether a file is a DOS COM program.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dos_int21`

INT 21h call offsets and AH values (b64 or path).

- Eingabefelder:
  - `b64` (string, optional)
  - `path` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dos_mz`

MZ header: CS:IP, SS:SP, relocations, e_lfanew (b64 or path).

- Eingabefelder:
  - `b64` (string, optional)
  - `path` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dos_psp`

PSP struct parse (b64 or path).

- Eingabefelder:
  - `b64` (string, optional)
  - `path` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dosya_izi`

Files written and read, extracted from recorded API events.

- Eingabefelder:
  - `text` (string, erforderlich) — JSON array of {api, args?, path?, key?}
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dotnet_cil`

CIL method dump with type names and IL bodies (paged).

- Eingabefelder:
  - `filtre` (string, optional)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `assembly`, `dosya`, `filtre`, `govdeler`, `method_sayisi`, `methods`, `not`, `ok`, `truncated`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_dotnet_cil_inspect`

[FAST OFFLINE] Pure-TS ECMA-335 .NET metadata + CIL opcode disassembler (#US strings, MethodDef IL, obfuscators) and Unity IL2CPP global-metadata.dat literal extractor.

- Eingabefelder:
  - `max_methods` (integer, optional)
  - `max_us_strings` (integer, optional)
  - `method_filter` (string, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dotnet_metadata`

Assembly name/version, references, P/Invoke modules, type and method names from the ECMA-335 tables.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `assembly`, `clr`, `dosya`, `methods`, `not`, `ok`, `referanslar`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_dump_triage`

Triage a Windows crash dump with cdb !analyze -v: exception or bugcheck, faulting stack, failure bucket and modules. Offline unless symbol_server is true.

- Eingabefelder:
  - `path` (string, erforderlich)
  - `symbol_server` (boolean, optional) — Download symbols from the Microsoft symbol server
  - `symbols` (string, optional) — Local symbol folder
  - `timeout_ms` (integer, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dwarf_ozet`

Summary of the DWARF debug information of an ELF.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `dosya`, `fonksiyonAdlari`, `ok`, `subprogramSayisi`, `unitSayisi`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_electron_fuses`

Read Electron fuse wire bytes after the fuse sentinel. Does not launch Electron.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `declaredLength`, `dosya`, `eksikFuseler`, `fuses`, `kapsama`, `not`, `ok`, `surum`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_electron_ipc`

Extract static IPC channels from Electron source text (offline, no execution).

- Eingabefelder:
  - `dosya` (string, optional)
  - `text` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_electron_window`

Classify BrowserWindow option keys and flag unsafe webPreferences. Does not open a window.

- Eingabefelder:
  - `text` (string, erforderlich) — BrowserWindow options as a JSON object
- outputSchema: vorhanden (Felder: `arac`, `bilinen`, `bilinmeyen`, `calisiyor`, `ok`, `uyarilar`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_elf_deep`

Deep ELF inspection: Notes, PT_DYNAMIC symbols, load bases, Linux .ko, ABI profile, debuglink CRC32.

- Eingabefelder:
  - `candidate_path` (string, optional)
  - `max_candidate_bytes` (integer, optional)
  - `max_symbols` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evidence_bundle`

Assemble a tamper-evident evidence bundle from items (inline text or ev_ references) and the retained entries they reference.

- Eingabefelder:
  - `ogeler` (string, erforderlich) — JSON array of {ad: name, inline?: short text, ref?: "ev_..."}
  - `sakli` (string, optional) — JSON array of retained {id: "ev_...", sha256, bytes, mime}; default []
- outputSchema: vorhanden (Felder: `digest`, `items`, `retained`, `tools_sha256`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evidence_markdown`

Verify a reaplus_evidence_bundle JSON and render a deterministic redacted Markdown triage report.

- Eingabefelder:
  - `text` (string, erforderlich)
  - `title` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evidence_verify`

Check the digests of an evidence bundle.

- Eingabefelder:
  - `text` (string, erforderlich) — Bundle JSON as returned by reaplus_evidence_bundle
- outputSchema: vorhanden (Felder: `ok`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evm_disasm`

EVM bytecode disassembly (hex, or path to hex/raw bytecode).

- Eingabefelder:
  - `hex` (string, optional)
  - `path` (string, optional)
- outputSchema: vorhanden (Felder: `arac`, `detay`, `ok`, `ozet`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evm_selector`

EVM 4-byte selector (keccak, offline); parameter names are stripped and uint/int canonicalized.

- Eingabefelder:
  - `sig` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evm_selectors`

EVM selectors from the dispatcher pattern (hex or path).

- Eingabefelder:
  - `hex` (string, optional)
  - `path` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evm_stats`

EVM opcode statistics (hex or path).

- Eingabefelder:
  - `hex` (string, optional)
  - `path` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evtx_inspect`

Decode a Windows Event Log (.evtx) offline: EventID, provider, channel, computer and EventData per record, EventID counts and security highlights (also reads Kubernetes audit logs).

- Eingabefelder:
  - `event_id` (integer, optional) — Return only this EventID
  - `limit` (integer, optional) — Records returned (default 100)
  - `offset` (integer, optional) — Skip this many matching records
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_expert_gate`

[MOE GATE] Activate Top-K domain experts (covering every ReaPlus tool) by natural-language intent, target path, or explicit expert IDs. Returns only the active expert tool schemas for reaplus_expert_run without bloating context.

- Eingabefelder:
  - `experts` (string[], optional)
  - `intent` (string, optional)
  - `path` (string, optional)
  - `top_k` (integer, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_expert_run`

[MOE EXECUTOR] WARNING: this runs the named tool, including tools that write files, start programs or touch live processes. Check the 'tool' argument before approving. Execute any ReaPlus domain expert tool on demand (even when hidden in REA_TOOLSETS=moe) through the full security, arg-normalization, error-recovery, and zero-loss artifact spillover pipeline.

- Eingabefelder:
  - `arguments` (object, optional)
  - `tool` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_fallback`

Chain to try when an engine is missing. Without mevcut, installed engines are detected on this machine.

- Eingabefelder:
  - `birincil` (string, erforderlich) — Preferred engine, e.g. ghidra
  - `mevcut` (string[], optional) — Available engines; omit to probe
- outputSchema: keine
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_file_strings`

[FAST OFFLINE] Bounded ASCII/UTF-16LE string extractor with automatic IOC categorization (URLs redacted, IPs, paths, APIs) and paging.

- Eingabefelder:
  - `include_utf16` (boolean, optional)
  - `limit` (integer, optional)
  - `min_length` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, erforderlich)
  - `pattern` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_firmware_caps`

Probe firmware extractors (binwalk, unblob) and offline readers on this host.

- Eingabefelder: keine
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_firmware_extract`

Extract a firmware image with unblob or binwalk. Linux host only; writes <path>.extracted.

- Eingabefelder:
  - `path` (string, erforderlich)
  - `timeout_s` (integer, optional)
  - `tool` (enum, optional)
- outputSchema: vorhanden (Felder: `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_firmware_fs_inspect`

Inspect firmware/containers offline: romfs, ISO9660+RockRidge, SquashFS, cpio (list + extract_path for romfs/cpio/SquashFS), Intel IFD, Coreboot, TRX, OTA, FPGA, Chromium .pak.

- Eingabefelder:
  - `extract_path` (string, optional)
  - `limit` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_firmware_handoff`

Verify a firmware image (size, SHA-256, detected formats) and hand it off to a Linux agent.

- Eingabefelder:
  - `neden` (string, erforderlich)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `handoff`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_firmware_mmio_scan`

Scan raw firmware/ELF for ARM64 MOVZ/MOVK and 32-bit literal MMIO peripheral addresses with optional CMSIS-SVD XML register mapping.

- Eingabefelder:
  - `limit` (integer, optional)
  - `path` (string, erforderlich)
  - `svd_xml` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_aot_header`

Dart snapshot header (f5f5dcdc): kind, version hash, features.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_blutter`

Dart analysis via Blutter (lib/<abi> directory, libapp.so or APK; honest error if missing).

- Eingabefelder:
  - `path` (string, erforderlich)
  - `timeout_s` (integer, optional)
- outputSchema: vorhanden (Felder: `izler`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_payload`

Locate the Flutter payload files of an app.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `izler`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_scan`

Look for Flutter/Dart traces in an app.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `buildId`, `dartMi`, `motor`, `ok`, `summary`, `tool`, `tur`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_snapshot`

Flutter AOT snapshot info: symbols, snapshot kind, 32-char version hash and features.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `dartMi`, `dartSurumu`, `details`, `izolasyon`, `magic`, `ok`, `summary`, `tool`, `tur`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_frida_api`

Trace calls (name, 4 raw args, retval) for a while. desen: * (imports of the program), module, function or module!function, with * wildcards.

- Eingabefelder:
  - `desen` (string, optional)
  - `limit` (integer, optional)
  - `pid` (integer, erforderlich)
  - `sure_ms` (integer, optional)
- outputSchema: vorhanden (Felder: `arac`, `cagrilar`, `eslesen_islev`, `kancali_islev`, `kirpildi`, `ok`, `pid`, `sayi`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_cond`

Watch calls reaching adres until the JavaScript condition over regs holds (e.g. parseInt(regs.rcx)===5); returns the registers of that hit. The target is not stopped.

- Eingabefelder:
  - `adres` (string, erforderlich)
  - `kosul` (string, erforderlich)
  - `max_hit` (integer, optional)
  - `pid` (integer, erforderlich)
  - `sure_ms` (integer, optional)
- outputSchema: vorhanden (Felder: `adres`, `arac`, `hitSayisi`, `ok`, `pid`, `registers`, `tid`, `tuttu`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_hook`

Hook one function (module!export or address) for a while and record calls with typed arguments, return value and caller.

- Eingabefelder:
  - `args` (enum[], optional)
  - `backtrace` (boolean, optional)
  - `limit` (integer, optional)
  - `pid` (integer, erforderlich)
  - `ret` (enum, optional)
  - `sure_ms` (integer, optional)
  - `target` (string, erforderlich)
- outputSchema: vorhanden (Felder: `address`, `arac`, `calls`, `count`, `ok`, `pid`, `target`, `truncated`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_pause`

Suspend the target process (NtSuspend).

- Eingabefelder:
  - `pid` (integer, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `durum`, `ok`, `pid`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_resume`

Resume a process that was suspended (pid).

- Eingabefelder:
  - `pid` (integer, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `durum`, `ok`, `pid`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_stalker`

Trace the calls of one thread (default: the first) with Stalker; returns raw targets and a per-symbol count.

- Eingabefelder:
  - `limit` (integer, optional)
  - `pid` (integer, erforderlich)
  - `sure_ms` (integer, optional)
  - `tid` (integer, optional)
- outputSchema: vorhanden (Felder: `arac`, `cagrilar`, `kirpildi`, `ok`, `ozet`, `pid`, `sayi`, `tid`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_step`

Single-step one instruction: waits until a thread executes adres, returns the address the CPU really went to and registers before/after.

- Eingabefelder:
  - `adres` (string, optional)
  - `pid` (integer, erforderlich)
  - `sure_ms` (integer, optional)
- outputSchema: vorhanden (Felder: `adres`, `arac`, `komut`, `ok`, `once`, `pid`, `sonra`, `sonraki`, `sonraki_sembol`, `tid`, `vurdu`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_fs_diff`

Added, removed and changed files between two snapshots.

- Eingabefelder:
  - `once` (string, erforderlich) — Earlier snapshot: JSON, a file holding it, or an art_ id
  - `sonra` (string, erforderlich) — Later snapshot, same forms
- outputSchema: vorhanden (Felder: `kayıt`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_fs_snapshot`

Snapshot a folder: size and mtime (optionally SHA-256) of every file, for reaplus_fs_diff and reaplus_timeline_merge.

- Eingabefelder:
  - `hash` (boolean, optional) — Also hash files up to 64 MiB
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `kayıt`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_fwimage_inspect`

Inspect firmware image headers offline (UBI EC/VID, DTBO, Image4 DER header-only).

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `dosya`, `ok`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_game_archive_inspect`

Inspect game archives offline: Unreal Engine .pak footer, UnityFS/Addressables/SerializedFile, and Sony PSP PBP / PARAM.SFO.

- Eingabefelder:
  - `limit` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ghidra_analyze`

Ghidra headless import and analysis (with optional -processor language ID).

- Eingabefelder:
  - `path` (string, erforderlich)
  - `processor` (string, optional)
- outputSchema: vorhanden (Felder: `arac`, `hedef`, `log`, `ok`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_apply_signature`

Apply a function prototype/name in the Ghidra project (kept for later calls when the project cache is on).

- Eingabefelder:
  - `addr` (string, erforderlich)
  - `path` (string, erforderlich)
  - `signature` (string, erforderlich)
- outputSchema: vorhanden (Felder: `addr`, `arac`, `hedef`, `kalici`, `ok`, `sonuc`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_batch_decompile`

Batch-decompile up to 50 addresses in one call (bounded headless runs).

- Eingabefelder:
  - `addrs` (string, erforderlich)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `hedef`, `ok`, `sonuclar`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ghidra_decompile`

Ghidra pseudo-code of the function at addr.

- Eingabefelder:
  - `addr` (string, erforderlich)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `addr`, `arac`, `hedef`, `kod`, `ok`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_define_type`

Define a struct/typedef/function type in the Ghidra project from a JSON spec (kept when the project cache is on).

- Eingabefelder:
  - `path` (string, erforderlich)
  - `spec` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `hedef`, `ok`, `sonuc`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_disasm`

Ghidra disassembly at addr.

- Eingabefelder:
  - `addr` (string, erforderlich)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `addr`, `arac`, `hedef`, `kod`, `ok`, `sayi`, `talimatlar`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_funcs`

List the functions of a binary with headless Ghidra.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `fonksiyonlar`, `hedef`, `ok`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_rename_comment`

Rename the function/label at an address and/or attach a comment in the cached Ghidra project; later decompile calls show it (needs the project cache).

- Eingabefelder:
  - `addr` (string, erforderlich)
  - `comment` (string, optional)
  - `name` (string, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `addr`, `arac`, `hedef`, `kalici`, `ok`, `sonuc`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_strings`

[HEAVY/EXTERNAL] Ghidra headless string list (prefer reaplus_file_strings for fast offline strings).

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `hedef`, `ok`, `strings`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_trace`

Snapshot -> Ghidra Trace import.

- Eingabefelder:
  - `kayit` (string, erforderlich)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `hedef`, `ok`, `sonuc`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_vt`

Function diff of two binaries: matched by name, then by address-independent body hash (stripped builds).

- Eingabefelder:
  - `eski` (string, erforderlich)
  - `yeni` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `degisen`, `eklenen`, `eski`, `ok`, `ozet`, `silinen`, `tasinan`, `yeni`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_xrefs`

Cross-references to addr, via headless Ghidra.

- Eingabefelder:
  - `addr` (string, erforderlich)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `addr`, `arac`, `hedef`, `ok`, `xrefs`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_go_buildinfo`

Go build-id + module dependencies.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_go_funclines`

Go function, address and file:line map parsed from pclntab (filter, paging).

- Eingabefelder:
  - `filtre` (string, optional)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_go_goresym`

GoReSym analysis, parsed JSON (honest error if missing).

- Eingabefelder:
  - `filtre` (string, optional)
  - `limit` (integer, optional)
  - `path` (string, erforderlich)
  - `standart` (boolean, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_go_module`

go.mod summary: module, go version, require (indirect flag) and replace lists.

- Eingabefelder:
  - `text` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_go_version`

Go version from a binary (path) or from text.

- Eingabefelder:
  - `path` (string, optional)
  - `text` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_gpu_header_inspect`

Inspect GPU asset headers offline (DDS/KTX2/GLB declared fields only).

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `dosya`, `ok`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_guided_workflows`

List guided workflow descriptors over registered rea tools (no execution).

- Eingabefelder:
  - `id` (string, optional)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_hap_liste`

List the files inside a HarmonyOS HAP.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `dosya`, `dosyalar`, `ok`, `sayi`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_hap_manifest`

Bundle name and version from a HAP manifest.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `bundleName`, `dosya`, `kaynak`, `ok`, `version`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_har_endpoint_map`

Endpoint map from a HAR or pcap/pcapng: paths, parameter names, auth schemes. Values are never returned.

- Eingabefelder:
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_hook_yara_synth`

[FAST OFFLINE] Canonical ImpHash/RichHash/256-bit fuzzy similarity fingerprinter + self-verified YARA-X rule, Frida trace JS & x64dbg script synthesizer.

- Eingabefelder:
  - `compare_with` (string, optional)
  - `outputs` (enum[], optional)
  - `path` (string, erforderlich)
  - `rule_name` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_hopper_istek`

Write a Hopper request file (target plus addresses); Hopper itself is not run.

- Eingabefelder:
  - `adresler` (string[], optional)
  - `out` (string, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `adresler`, `arac`, `hedef`, `hopper`, `istekDosyasi`, `ok`)
- annotations: vorhanden (destructiveHint=true, readOnlyHint=false)

### `reaplus_hopper_tara`

Offline string/regex scan; returns match offsets with surrounding text.

- Eingabefelder:
  - `desen` (string, erforderlich)
  - `limit` (integer, optional)
  - `path` (string, erforderlich)
  - `regex` (boolean, optional)
- outputSchema: vorhanden (Felder: `arac`, `desen`, `eslesmeler`, `hedef`, `ok`, `regex`, `sayi`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ida_flirt`

String-heuristic compiler/library guess; not a real FLIRT signature (apply signatures to the reaplus_ida_idb output in IDA for that).

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `eslesmeler`, `guven`, `hedef`, `idaMevcut`, `kutuphane`, `method`, `not`, `ok`, `sayi`, `surumler`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ida_hexrays_caps`

Hex-Rays readiness: whether idat is present; probe=true runs idat on a temporary database and asks the decompiler plugin.

- Eingabefelder:
  - `probe` (boolean, optional)
- outputSchema: vorhanden (Felder: `arac`, `decompiler`, `kurulu`, `neden`, `ok`, `protocol`, `yol`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ida_idb`

Create an IDA database for a binary in batch mode (needs idat).

- Eingabefelder:
  - `out` (string, erforderlich)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `hedef`, `idat`, `idb`, `ok`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_il2cpp_dump`

Dump via Il2CppDumper (honest error if missing).

- Eingabefelder:
  - `binary_path` (string, erforderlich)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `cikti`, `dosya`, `dosyaSayisi`, `log`, `ok`, `ozet`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_il2cpp_metadata`

IL2CPP global-metadata counts with per-call adjustable budgets.

- Eingabefelder:
  - `binary_path` (string, optional)
  - `max_file_bytes` (integer, optional)
  - `max_native_link_bytes` (integer, optional)
  - `max_structures` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `assemblySayisi`, `dosya`, `goruntuSayisi`, `metodSayisi`, `not`, `ok`, `ozet`, `sinifSayisi`, `surum`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_il2cpp_methods`

IL2CPP method names with declaring type (paged).

- Eingabefelder:
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `dosya`, `imzaSayisi`, `imzalar`, `metodSayisi`, `not`, `ok`, `sinirli`, `surum`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ilspy_decompile`

Decompile a .NET assembly to C# with ILSpy into out.

- Eingabefelder:
  - `out` (string, erforderlich)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `ciktiDir`, `cs_sayisi`, `dosya`, `not`, `ok`, `uyari`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_investigate`

Automatic investigation plan (sniff + score + fallbacks).

- Eingabefelder:
  - `path` (string, erforderlich)
  - `soru` (string, optional)
- outputSchema: vorhanden (Felder: `arac`, `intelligence`, `motor`, `motor_kurulu`, `ok`, `plan`, `skor`, `tip`, `yedekler`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ioc_export`

Extract indicators (IPs, domains, URLs, e-mails, hashes) from evidence files or text and export them as a STIX 2.1 bundle or CSV.

- Eingabefelder:
  - `format` (enum, optional)
  - `include_file_hashes` (boolean, optional) — Add the SHA-256 of each input file
  - `include_private` (boolean, optional) — Keep private and loopback addresses
  - `limit` (integer, optional)
  - `paths` (string[], optional)
  - `text` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ipa_inspect`

IPA offline: Info.plist, entitlements, provisioning profile, Mach-O encryption flag and frameworks.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jadx_class_view`

Bounded class view over existing jadx output (fields/methods pages).

- Eingabefelder:
  - `ciktiDir` (string, erforderlich)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `sinif` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `dosya`, `ok`, `sinif`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jadx_classes`

APK class list (paged; optional name filter).

- Eingabefelder:
  - `apk_path` (string, erforderlich)
  - `filtre` (string, optional)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
- outputSchema: vorhanden (Felder: `arac`, `cache_hit`, `hatali_sinif`, `limit`, `next_offset`, `offset`, `ok`, `siniflar`, `toplam_sinif`, `truncated`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_jadx_decompile`

Decompile a single APK class.

- Eingabefelder:
  - `apk_path` (string, erforderlich)
  - `out` (string, erforderlich)
  - `sinif` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `bayt`, `ciktiDir`, `dosya`, `hatali_sinif`, `ok`, `sinif`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_jadx_full`

Decompile a whole APK with JADX into the out folder.

- Eingabefelder:
  - `apk_path` (string, erforderlich)
  - `out` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `ciktiDir`, `hatali_sinif`, `java_dosya_sayisi`, `ok`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_jadx_manifest`

[NEEDS JAVA/JADX] APK manifest summary (prefer reaplus_android_axml_inspect for instant zero-Java offline decoding).

- Eingabefelder:
  - `apk_path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `aktiviteler`, `apk`, `arac`, `hatali_sinif`, `izinler`, `ok`, `paket`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_jadx_method_view`

Bounded method body view over existing jadx output.

- Eingabefelder:
  - `ciktiDir` (string, erforderlich)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `sinif` (string, erforderlich)
  - `yontem` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `dosya`, `ok`, `sinif`, `tool`, `yontem`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jadx_methods`

Method declarations in decompile output (paged; optional class filter).

- Eingabefelder:
  - `dir` (string, erforderlich)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `sinif` (string, optional)
- outputSchema: vorhanden (Felder: `arac`, `limit`, `methodlar`, `next_offset`, `offset`, `ok`, `toplam`, `truncated`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jadx_read`

Read a decompiled class by exact name (400-line pages).

- Eingabefelder:
  - `dir` (string, erforderlich)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `sinif` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `dosya`, `next_offset`, `offset`, `ok`, `satirlar`, `toplam_satir`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jadx_xrefs`

Plain text search across decompile output (not a call graph; reaplus_dex_search gives call xrefs).

- Eingabefelder:
  - `dir` (string, erforderlich)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `terim` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `kayitlar`, `limit`, `next_offset`, `offset`, `ok`, `toplam`, `truncated`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jeb_sorgu`

Call a JEB MCP endpoint (initialize handshake, then method with JSON params); plain HTTP POST if the endpoint does not speak MCP.

- Eingabefelder:
  - `govde` (string, optional)
  - `url` (string, erforderlich)
  - `yontem` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `durum`, `govde`, `ok`, `protokol`, `url`, `yontem`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_jeb_units`

List JEB units from a bridge script output file (bounded paging).

- Eingabefelder:
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_bundle`

Bundle module inventory: format, module ids, imports, exports, source map reference.

- Eingabefelder:
  - `text` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_deobfuscate`

[FAST OFFLINE] Pure-TS JS deobfuscator, Hermes HBC bytecode & RN .jsbundle extractor, Webpack chunks, VLQ SourceMap, Electron ASAR/IPC.

- Eingabefelder:
  - `path` (string, erforderlich)
  - `sourcemap_path` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_export_shape`

Functions, classes, ESM and CommonJS exports of a JS file.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_require`

Require/import graph (#imports/exports wildcards + imported_node_id filter).

- Eingabefelder:
  - `imported_node_id` (string, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_runtime_observe`

Statically observe JS tool registrations and fetch/XHR/axios/WebSocket endpoints (no execution).

- Eingabefelder:
  - `detail` (enum, optional)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `text` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_source_bundle`

Compare source-map sources with bundle modules (added/removed/shared).

- Eingabefelder:
  - `bundle` (string, erforderlich)
  - `limit` (integer, optional)
  - `map` (string, erforderlich)
  - `offset` (integer, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_sourcemap`

Source-map summary; with line/column (1-based line, 0-based column) resolves the original position.

- Eingabefelder:
  - `column` (integer, optional)
  - `line` (integer, optional)
  - `text` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_kb_annotate`

Persistent per-target (SHA-256) RE Knowledge Base: upsert, get, list, search, delete or clear (confirm: true) function renames, comments, C signatures, and tags across sessions.

- Eingabefelder:
  - `action` (enum, optional)
  - `address` (string, optional)
  - `comment` (string, optional)
  - `confidence` (number, optional)
  - `confirm` (boolean, optional) — Required for clear
  - `name` (string, optional)
  - `query` (string, optional)
  - `tag` (string, optional)
  - `tags` (string[], optional)
  - `target` (string, erforderlich)
  - `type_sig` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=true, readOnlyHint=false)

### `reaplus_kb_export`

Export a target's persistent RE Knowledge Base as a ready-to-import Ghidra Python, IDAPython, x64dbg (.dd64), Radare2, Markdown, or JSON script.

- Eingabefelder:
  - `format` (enum, erforderlich)
  - `image_base` (string, optional) — Hex image base to subtract for x64dbg module-relative addresses
  - `module_name` (string, optional)
  - `target` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_kuna_caps`

Probe a caller-installed Kuna binary (REA_KUNA_BIN or PATH).

- Eingabefelder: keine
- outputSchema: vorhanden (Felder: `arac`, `kurulu`, `neden`, `ok`, `surum`, `yol`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_kuna_selection`

Kuna engine selection for a target (decision only; no analysis run).

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `fallback_engine`, `hedef`, `hedef_turu`, `kurulu`, `neden`, `ok`, `secilen`, `yol`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_legacy_native_inspect`

Inspect legacy/installer Windows binaries offline: AutoIt, AutoHotkey, Delphi/C++Builder DFM (TPF0), Classic VB5/VB6, Nuitka, and Squirrel.Windows RELEASES.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_lldb_script`

Run LLDB commands against a program. They can EXECUTE THE TARGET. Give commands (inline text) or script (file). Needs lldb (REA_LLDB_PATH or PATH). REALDB test images are stepped by the built-in interpreter.

- Eingabefelder:
  - `commands` (string, optional) — LLDB commands, one per line
  - `path` (string, erforderlich)
  - `script` (string, optional) — Path of an LLDB command file
- outputSchema: vorhanden (Felder: `arac`, `engine`, `ok`, `output`, `pc`, `stop_reason`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_macho_classdump`

class-dump output (honest error if missing).

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_function_starts`

Decode LC_FUNCTION_STARTS ULEB128 addresses (thin or first FAT slice).

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_info`

Mach-O header (architecture + file type).

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_loads`

Mach-O load commands: segments and linked libraries.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_objc`

List Objective-C classes and categories of a Mach-O (read-only).

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_otool`

otool output (honest error if missing).

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_managed_compare`

Member differences between two managed (.NET) assemblies.

- Eingabefelder:
  - `a` (string, erforderlich)
  - `b` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `detay`, `ok`, `ozet`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_managed_import`

Normalize findings JSON ([{bulgu, uye}]) into a reconstruction record; pass json (text). Nothing is written.

- Eingabefelder:
  - `json` (string, optional)
  - `path` (string, optional)
- outputSchema: vorhanden (Felder: `arac`, `detay`, `ok`, `ozet`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_managed_verify`

Check expected names (dependencies, types, methods) against a .NET assembly path or metadata JSON; beklenen is a JSON array.

- Eingabefelder:
  - `beklenen` (string, erforderlich)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `detay`, `ok`, `ozet`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mem_dump_create`

Write a minidump of a live process to 'path' (full memory unless full:false). The file holds everything in the process memory. Needs onay: true (ask the user first). Refuses system processes and this server.

- Eingabefelder:
  - `full` (boolean, optional)
  - `onay` (boolean, erforderlich)
  - `overwrite` (boolean, optional)
  - `path` (string, erforderlich)
  - `pid` (integer, erforderlich)
- outputSchema: vorhanden (Felder: `bytes`, `full`, `name`, `ok`, `path`, `pid`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_mem_dump_info`

Summarize a Windows minidump of any size via reaplus-mem: modules, thread and region counts, architecture.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arch`, `bytes`, `modules`, `ok`, `regions`, `threads`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mem_dump_scan`

Search the memory saved in a Windows minidump for a byte pattern with ?? wildcards, or a typed value (value + type).

- Eingabefelder:
  - `limit` (integer, optional)
  - `path` (string, erforderlich)
  - `pattern` (string, optional)
  - `type` (enum, optional)
  - `value` (number | string, optional)
- outputSchema: vorhanden (Felder: `matches`, `ok`, `truncated`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mem_modules`

List the loaded modules of a live process (name, base, size, path) via reaplus-mem.

- Eingabefelder:
  - `pid` (integer, erforderlich)
- outputSchema: vorhanden (Felder: `modules`, `ok`, `truncated`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_mem_pointers`

Find pointer chains leading to an address in a live process.

- Eingabefelder:
  - `address` (string, erforderlich)
  - `depth` (integer, optional)
  - `limit` (integer, optional)
  - `max_offset` (integer, optional)
  - `pid` (integer, erforderlich)
- outputSchema: vorhanden (Felder: `chains`, `ok`, `truncated`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_mem_read`

Read up to 64 KiB of a live process via reaplus-mem, as hex or (as: strings) as its ASCII/UTF-16 strings.

- Eingabefelder:
  - `address` (string, erforderlich)
  - `as` (enum, optional)
  - `length` (integer, erforderlich)
  - `min_len` (integer, optional)
  - `pid` (integer, erforderlich)
- outputSchema: vorhanden (Felder: `address`, `hex`, `length`, `ok`, `strings`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_mem_regions`

List the committed memory regions of a live process (base, size, protection, type) via reaplus-mem.

- Eingabefelder:
  - `pid` (integer, erforderlich)
- outputSchema: vorhanden (Felder: `ok`, `regions`, `truncated`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_mem_resolve`

Turn a restart-stable reference into an address: address, or module with offset or export name, then each entry of 'offsets' dereferences the pointer and adds it (the chain form reaplus_mem_pointers returns).

- Eingabefelder:
  - `address` (string, optional)
  - `export` (string, optional)
  - `module` (string, optional)
  - `offset` (integer, optional)
  - `offsets` (integer[], optional)
  - `pid` (integer, erforderlich)
- outputSchema: vorhanden (Felder: `address`, `module`, `ok`, `steps`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mem_scan`

Search a live process for a byte pattern with ?? wildcards, or a typed value (value + type; tolerance for f32/f64). 'protect' keeps regions with those r/w/x rights, 'module' searches one module, 'addresses' re-checks earlier hits.

- Eingabefelder:
  - `addresses` (string[], optional)
  - `limit` (integer, optional)
  - `module` (string, optional)
  - `pattern` (string, optional)
  - `pid` (integer, erforderlich)
  - `protect` (string, optional)
  - `tolerance` (number, optional)
  - `type` (enum, optional)
  - `value` (number | string, optional)
- outputSchema: vorhanden (Felder: `matches`, `ok`, `scanned_bytes`, `skipped_bytes`, `truncated`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_mem_scan_diff`

Narrow a value hunt. Take values (addresses, or address + length), then pass the returned entries back as 'previous' with mode changed/unchanged/increased/decreased.

- Eingabefelder:
  - `address` (string, optional)
  - `addresses` (string[], optional)
  - `length` (integer, optional)
  - `limit` (integer, optional)
  - `mode` (enum, optional)
  - `pid` (integer, erforderlich)
  - `previous` (object[], optional)
  - `tolerance` (number, optional)
  - `type` (enum, erforderlich)
- outputSchema: vorhanden (Felder: `entries`, `mode`, `ok`, `truncated`, `type`, `unreadable`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mem_write`

WARNING: changes the memory of a live process, including code pages. Writes up to 4096 hex bytes and returns the old ones. Needs onay: true (ask the user first). Refuses system processes and this server.

- Eingabefelder:
  - `address` (string, erforderlich)
  - `hex` (string, erforderlich)
  - `onay` (boolean, erforderlich)
  - `pid` (integer, erforderlich)
- outputSchema: vorhanden (Felder: `address`, `new`, `ok`, `old`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_minidump_inspect`

Inspect a Windows Minidump (.dmp MDMP) offline: streams, system info, modules, threads, crash exception code and faulting module+RVA.

- Eingabefelder:
  - `limit` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mips_funcs`

MIPS JAL target pre-scan, endianness from ELF (b64 or path).

- Eingabefelder:
  - `b64` (string, optional)
  - `path` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mips_psp_profile`

DOS INT 21h and MIPS JAL scan (b64 or path). An ELF32 MIPS header adds machine, entry, and flags read from the file. iskelet stays true because the JAL scan is not a function list.

- Eingabefelder:
  - `b64` (string, optional)
  - `path` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_missing_reason`

Why an engine is needed, how to install it on this platform, the fallback, and whether it is installed now.

- Eingabefelder:
  - `eksik` (string, erforderlich) — Engine name, e.g. jadx
  - `platform` (string, optional)
- outputSchema: vorhanden (Felder: `alternatif`, `eksik`, `kur`, `kurulu`, `neden`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_model_inspect`

Inspect ML models (GGUF, Safetensors, PyTorch ZIP) and run a safe non-executing static Pickle opcode audit for RCE gadgets.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_net_capture`

Capture one localhost/data: request through mitmdump into a HAR file (out, default net.har).

- Eingabefelder:
  - `out` (string, optional)
  - `sure_sn` (integer, optional)
  - `url` (string, erforderlich)
- outputSchema: vorhanden (Felder: `kayıt`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_obligation_advance`

Move one finding forward: `kod` links the code (state `kodlandı`); adding `test` links its test (state `testli`). Returns the new ledger; an unknown finding is an error.

- Eingabefelder:
  - `bulgu` (string, erforderlich) — Finding text exactly as in the ledger
  - `defter` (string, erforderlich) — Ledger JSON as returned by reaplus_obligation_ledger
  - `kod` (string, erforderlich) — Code reference, e.g. src/a.ts:31
  - `test` (string, optional) — Test reference, e.g. tests/a.test.mjs::name
- outputSchema: vorhanden (Felder: `links`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_obligation_close`

Seal a ledger whose chain is complete; fails naming the open findings otherwise.

- Eingabefelder:
  - `text` (string, erforderlich) — Ledger JSON as returned by reaplus_obligation_ledger or _advance
- outputSchema: vorhanden (Felder: `kapatıldı`, `links`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_obligation_ledger`

Start an obligation ledger: each finding must later get a code reference and a test (reaplus_obligation_advance). Duplicate findings are merged.

- Eingabefelder:
  - `bulgular` (string[], erforderlich)
  - `evidence_digest` (string, erforderlich)
  - `tools_sha256` (string, erforderlich)
- outputSchema: vorhanden (Felder: `evidence_digest`, `kapatıldı`, `ledger_id`, `links`, `tools_sha256`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=false, openWorldHint=false, readOnlyHint=true)

### `reaplus_obligation_summary`

Ledger state counts, coded and tested percentages and open findings.

- Eingabefelder:
  - `text` (string, erforderlich) — Ledger JSON as returned by reaplus_obligation_ledger or _advance
- outputSchema: vorhanden (Felder: `acik_bulgular`, `coverage_percent`, `durumlar`, `kapatildi`, `total`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_obligation_verify`

List the findings whose chain is incomplete (no code, or testli without test).

- Eingabefelder:
  - `text` (string, erforderlich) — Ledger JSON as returned by reaplus_obligation_ledger or _advance
- outputSchema: vorhanden (Felder: `eksik`, `ok`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_oci_inspect`

Inspect an OCI image layout offline: layout version, index manifests and blob digest verification. Does not pull.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `dosya`, `ok`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_packer_identify`

Identify 20+ PE/ELF packers, protectors and installers offline (UPX, Themida, VMProtect, Enigmavb, ASPack, MPRESS, NSIS, Inno, PyInstaller, AutoIt) with section entropy.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_patch_diff`

[FAST OFFLINE] Zero-Ghidra opcode-normalized N-day & security patch differ (relocation-invariant function matching, branch/bounds delta, hardening & string diff).

- Eingabefelder:
  - `max_candidates` (integer, optional)
  - `new_path` (string, erforderlich)
  - `old_path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `new_path`, `ok`, `old_path`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pcap_oku`

pcap/pcapng TCP reassembly per direction (retransmissions dropped, payload as text or hex). TLS is decrypted only with a keylog file and tshark (REA_TSHARK_PATH, PATH or the default Wireshark folder).

- Eingabefelder:
  - `keylog` (string, optional)
  - `limit` (integer, optional)
  - `max_bytes` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pcap_packets`

Bounded classic-pcap packet inventory (producer limits explicit).

- Eingabefelder:
  - `limit` (integer, optional)
  - `max_captured_bytes_per_packet` (integer, optional)
  - `max_packets` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, erforderlich)
  - `total_scan_cap` (integer, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pcap_streams_ja3`

[FAST OFFLINE] Pure-TS PCAP/PCAPNG TCP stream reassembly (HTTP/WebSocket/Protobuf preview), TLS ClientHello SNI/ALPN + MD5 JA3 fingerprinting, and DNS DGA/tunnel detection.

- Eingabefelder:
  - `max_packets` (integer, optional)
  - `max_streams` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pdb_indir`

Download a PDB from the Microsoft symbol server using the CodeView RSDS record in the PE debug directory + integrity + cache.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `cache`, `dosya`, `guid`, `ok`, `pdb`, `url`, `yas`, `yol`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_pdb_symbols`

Read symbols from a PDB (path = PDB or its PE): list/filter, or resolve an RVA to name+offset. Finds the PDB next to the PE or in the reaplus_pdb_indir cache.

- Eingabefelder:
  - `address` (string, optional)
  - `filter` (string, optional)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, erforderlich)
  - `pdb_path` (string, optional)
- outputSchema: vorhanden (Felder: `arac`, `dosya`, `ok`, `pdb`, `pe_eslesmesi_dogrulandi`, `sembol_sayisi`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pdb_yolu`

PDB path and GUID from the PE debug directory.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `dosya`, `guid`, `ok`, `pdb`, `yas`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_deep`

Deep PE inspection: Authenticode/PKCS#7 signer names, Load Config (CFG/SafeSEH/Cookie), and Resource/VersionInfo/Manifest.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_exports`

PE export table: names, ordinals, RVAs and forwarders (paged, name filter).

- Eingabefelder:
  - `filter` (string, optional)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `dll`, `dosya`, `exports`, `offset`, `ok`, `sayi`, `toplam`, `truncated`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_functions`

PE function boundaries from .pdata plus export/PDB/entry names (no external tool).

- Eingabefelder:
  - `filter` (string, optional)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, erforderlich)
  - `pdb_path` (string, optional)
- outputSchema: vorhanden (Felder: `arac`, `dosya`, `fonksiyonlar`, `offset`, `ok`, `pdb`, `sayi`, `toplam`, `truncated`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_imports`

PE imports incl. delay-load; all DLL names, functions paged (default 200).

- Eingabefelder:
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `dlls`, `dosya`, `fonksiyonlar`, `gecikmeli_dlls`, `not`, `offset`, `ok`, `sayi`, `toplam`, `truncated`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_info`

PE header information.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `bit`, `dosya`, `entry`, `entry_hex`, `machine`, `machine_hex`, `ok`, `section_sayisi`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_overlay`

PE overlay size, certificate table and load-config summary (offline, bounded).

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `details`, `dosya`, `ok`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_resources_extract`

List PE resources (type/name/lang/size/sha256) and, with out, extract them (icons as .ico).

- Eingabefelder:
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `out` (string, optional)
  - `path` (string, erforderlich)
  - `type` (string, optional)
- outputSchema: vorhanden (Felder: `arac`, `dosya`, `kaynaklar`, `offset`, `ok`, `sayi`, `toplam`, `truncated`, `yazilan`)
- annotations: vorhanden (destructiveHint=true, readOnlyHint=false)

### `reaplus_pe_sections`

PE section table: virtual/raw layout, flags, entropy.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `bolumler`, `dosya`, `ok`, `sayi`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pkg_inspect`

Inspect a macOS flat .pkg (xar) offline: header and bounded TOC member list. Does not extract or install.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `dosya`, `ok`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_prefetch_lnk_inspect`

Parse a Windows Prefetch file (also MAM-compressed), a .lnk shortcut or a Jump List: what ran, how often, when, and which files or targets it points at.

- Eingabefelder:
  - `limit` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pro_bridges_caps`

Probe optional pro RE bridges (FLARE FLOSS, Unicorn, Binary Ninja MCP, Ghidra FindTypeRefs) and optionally run bounded FLOSS string decoding.

- Eingabefelder:
  - `mode` (enum, optional)
  - `path` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_process_caps`

Check what process observation this host supports.

- Eingabefelder: keine
- outputSchema: vorhanden (Felder: `details`, `kayıt`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_process_compare`

Run a program twice, with pipes and under a Windows pseudo console (ConPTY), and compare exit code and text.

- Eingabefelder:
  - `args` (string[], optional)
  - `cmd` (string, erforderlich)
  - `timeout_ms` (integer, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_process_list`

List running processes (pid, parent, name, path, bitness) via reaplus-mem; 'name' filters by substring.

- Eingabefelder:
  - `limit` (integer, optional)
  - `name` (string, optional)
- outputSchema: vorhanden (Felder: `ok`, `processes`, `total`, `truncated`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_process_run`

Run one program (no shell) and record exit code, duration, stdout and stderr (32 KiB each). cmd is the program; args its arguments.

- Eingabefelder:
  - `args` (string[], optional)
  - `cmd` (string, erforderlich)
  - `timeout_ms` (integer, optional)
- outputSchema: vorhanden (Felder: `kayıt`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_project_cache`

Inspect, prune, or clear persistent SHA-256 Ghidra and JADX analysis project caches (enables 10-30x faster repeated queries).

- Eingabefelder:
  - `action` (enum, optional)
  - `kind` (enum, optional)
  - `max_entries` (integer, optional)
  - `sha256` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=true, readOnlyHint=false)

### `reaplus_protobuf_wire_decode`

[FAST OFFLINE] Schemaless Protobuf wire-format recursive decoder (hex, base64, gRPC frame, or file+offset) with inferred proto3 schema skeleton.

- Eingabefelder:
  - `encoding` (enum, optional)
  - `input` (string, erforderlich)
  - `length` (integer, optional)
  - `offset` (integer, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_protocol_infer`

[FAST OFFLINE] Multi-sample unknown binary protocol/TLV/CRC32/length/sequence auto-inferencer generating Kaitai Struct (.ksy) & Wireshark Lua dissectors.

- Eingabefelder:
  - `encoding` (enum, optional)
  - `pcap_path` (string, optional)
  - `protocol_name` (string, optional)
  - `samples` (string[], optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pwn_elf_layout`

ELF sections, segments and exploit mitigations.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pwn_gadgets`

ret-terminated gadgets from disassembly text, or from an x86/x64 ELF/PE (path).

- Eingabefelder:
  - `path` (string, optional)
  - `text` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pyc_inspect`

Inspect a CPython .pyc header offline: magic, flags, timestamp or hash fields.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `dosya`, `ok`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pyinstaller_extract`

List a PyInstaller executable's CArchive/PYZ entries and, with out, extract them as files and .pyc (inspect with reaplus_pyc_inspect). Python is not run.

- Eingabefelder:
  - `filter` (string, optional)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `out` (string, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `dosya`, `girdiler`, `offset`, `ok`, `python`, `sayi`, `toplam`, `truncated`, `uyarilar`, `yazilan`)
- annotations: vorhanden (destructiveHint=true, readOnlyHint=false)

### `reaplus_r2_callgraph`

Function call graph of a binary, via radare2.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `fonksiyonlar`, `hedef`, `kenar_sayisi`, `ok`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_r2_debug`

One-shot batch debug: run a Windows PE under cdb, break at addr (static VA, runtime address or module!name), return registers, stack and code. ok:false if the breakpoint is not reached.

- Eingabefelder:
  - `addr` (string, erforderlich)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `bpAddr`, `cikti`, `hedef`, `motor`, `not`, `ok`, `reached`, `registers`, `runtime_address`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_r2_esil`

Emulate from addr with radare2 ESIL and return the registers.

- Eingabefelder:
  - `addr` (string, erforderlich)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `addr`, `adim`, `arac`, `hedef`, `ok`, `regs`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_raw_bytes_inspect`

Bounded file-offset hex+ASCII dump, window entropy, and hex wildcard or ASCII pattern search.

- Eingabefelder:
  - `ascii_pattern` (string, optional)
  - `hex_pattern` (string, optional)
  - `length` (integer, optional)
  - `max_matches` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_readiness`

Reconstruction readiness score from counts, an evidence bundle or an obligation ledger.

- Eingabefelder:
  - `text` (string, erforderlich) — JSON: {fonksiyonlar, problemler, bilinmeyenler} counts, or a reaplus_evidence_bundle / reaplus_obligation_ledger result
- outputSchema: vorhanden (Felder: `arac`, `eksik`, `ok`, `seviye`, `skor`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_recon_funcs`

Function list from decompiler pseudo-code (C signatures, sub_X, function X).

- Eingabefelder:
  - `text` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_recon_harness`

C harness draft from pseudo-code: type aliases, stubs, definitions and a main calling each function.

- Eingabefelder:
  - `text` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_recon_tag`

Case tag record (case id, note, pseudo-code hash and function names); returned, not stored.

- Eingabefelder:
  - `case_id` (string, optional)
  - `note` (string, optional)
  - `text` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_registry_hive_inspect`

Read an offline Windows registry hive (SOFTWARE, SYSTEM, NTUSER.DAT): Run keys, services and UserAssist, or the subkeys and values of one key.

- Eingabefelder:
  - `key` (string, optional) — Key below the hive root, e.g. ControlSet001\Services; omit for the artifact summary
  - `limit` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_registry_izi`

Registry writes and deletions, extracted from recorded API events.

- Eingabefelder:
  - `text` (string, erforderlich) — JSON array of {api, args?, path?, key?}
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_release_exposure`

Scan a file/dir inventory for exposure facts (credential names, home paths, signing fields; values never returned).

- Eingabefelder:
  - `limit` (integer, optional)
  - `max_bytes_per_file` (integer, optional)
  - `max_files` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, optional)
  - `text` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_rom_inspect`

Inspect console ROM headers offline (iNES/Genesis/GBA declared fields only).

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `dosya`, `ok`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_route_intent`

[START HERE / ROUTER] Route a natural-language goal (EN or TR) plus optional file path to the top 1-5 ReaPlus tools with pre-filled arguments and disambiguation notes.

- Eingabefelder:
  - `limit` (integer, optional)
  - `path` (string, optional)
  - `question` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_scan_repo`

Scan a folder or file: type of each file and the tool to open it with.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_scan_repo_paralel`

Same scan as reaplus_scan_repo with adjustable parallelism and an error list.

- Eingabefelder:
  - `eszamanlilik` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `iptalEdildi`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_session_snapshot`

Bounded snapshot of a conduit session event buffer (in-process only).

- Eingabefelder:
  - `after` (integer, optional)
  - `limit` (integer, optional)
  - `session_id` (string, erforderlich)
  - `tail` (boolean, optional)
- outputSchema: vorhanden (Felder: `arac`, `createdAt`, `engine`, `event`, `ok`, `session_id`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_sigma_scan`

Match Sigma rules against an EVTX file, auditd log or JSON events. Rules that use unsupported features are listed, never counted as no match.

- Eingabefelder:
  - `limit` (integer, optional)
  - `path` (string, erforderlich) — EVTX, auditd log or JSON/JSONL events
  - `rules` (string, optional) — Sigma YAML text (or give rules_path)
  - `rules_path` (string, optional) — A .yml rule file or a folder of them
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_sniff`

Identify a file type by magic bytes and suggest an engine. Give path or base64 bytes.

- Eingabefelder:
  - `b64dosya` (string, optional) — First bytes, base64
  - `path` (string, optional)
- outputSchema: vorhanden (Felder: `makine`, `motor`, `tip`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_sqlite_query`

Run a strictly read-only SQLite query (SELECT/WITH/PRAGMA/EXPLAIN) with row and byte budgets.

- Eingabefelder:
  - `limit` (integer, optional)
  - `path` (string, erforderlich)
  - `sql` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_sqlite_snapshot`

Read the SQLite header, tables, full schema (columns/indexes/views/triggers via node:sqlite), and row counts read-only.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `details`, `dosya`, `ok`, `sayfaBoyutu`, `tablolar`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_storage_dump`

Cookies and localStorage of a page. Values are masked unless mask is false.

- Eingabefelder:
  - `mask` (boolean, optional)
  - `url` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_string_deobfuscate`

[FAST OFFLINE] Reconstruct x86/x64 stack-strings, run 1-byte XOR sweep / multi-byte XOR key decode, Caesar shift probe, and embedded Base64 decoding.

- Eingabefelder:
  - `max_results` (integer, optional)
  - `min_len` (integer, optional)
  - `path` (string, erforderlich)
  - `xor_key` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_timeline_merge`

Merge EVTX, auditd, pcap, filesystem snapshot (reaplus_fs_snapshot JSON) and crash/event JSON files into one time-ordered timeline.

- Eingabefelder:
  - `contains` (string, optional) — Keep events containing this text
  - `from` (string, optional) — ISO-8601 lower bound
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `paths` (string[], erforderlich)
  - `to` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_toolchain_identify`

Identify 16+ native/managed toolchains (Rust+cargo-auditable+UniFFI, Go, Nim, Zig, GHC, OCaml, D, Fortran, MSVC/GCC/Clang, Swift, .NET, Flutter, Electron, PyInstaller, UPX).

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ttd_info`

Read a Windows time-travel trace (.run) or crash dump with cdb: modules; for traces also the lifetime, events and optionally the calls of one function. TTD queries need the cdb that ships with WinDbg (REA_CDB_PATH). REATD test files are parsed directly.

- Eingabefelder:
  - `calls` (string, optional) — module!function whose calls to list (.run only)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `engine`, `module_count`, `modules`, `ok`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_typedef_oner`

Suggest argument names for recorded API calls and propagate them across registers.

- Eingabefelder:
  - `text` (string, erforderlich) — JSON {cagrilar: [{api, args: [{reg}]}]}
- outputSchema: vorhanden (Felder: `arac`, `ok`, `oneriler`, `sayi`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_uefi_extract`

Extract one FFS file (by UI name or GUID) to a new path: PE32/TE/raw section body by default, section=all for the whole file body. Never overwrites.

- Eingabefelder:
  - `name` (string, optional)
  - `out` (string, erforderlich)
  - `path` (string, erforderlich)
  - `section` (enum, optional)
- outputSchema: vorhanden (Felder: `details`, `dosya`, `ok`, `tool`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_uefi_inspect`

UEFI image: firmware volumes (incl. LZMA/Brotli-nested), FFS files with standard GUIDs, UI names and sections. Does not flash or execute.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `dosya`, `ok`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_uefi_nvram_inspect`

EDK2 variable store (NVRAM/OVMF_VARS): names, vendor GUIDs, sizes, attributes and state. Does not write variables.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `dosya`, `ok`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_unpack_hunt`

Guided flow for an unknown packer.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `adimlar`, `arac`, `karar`, `ok`, `paketleyiciler`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_unpack_try`

Detect the packer of a file and try the matching unpacker.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `sonuc`, `yontem`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_upx_info`

[EXTERNAL] Check UPX compression via upx CLI (prefer reaplus_packer_identify for 20+ packers offline).

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `cikti`, `dosya`, `not`, `ok`, `sikisik`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_upx_unpack`

Unpack a UPX-packed file into out.

- Eingabefelder:
  - `out` (string, erforderlich)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `cikti`, `dosya`, `log`, `ok`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_v8cache_inspect`

Read the header of a V8 code cache (bytenode .jsc, cachedData): magic, version hash, source length, flag hash and whether it was built by the same V8 as this server. Never executes it.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `dosya`, `ok`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_vsix_inspect`

Inspect a VSIX package offline: extension.vsixmanifest identity, targets, assets and native members. Does not install.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `dosya`, `ok`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_wasm_decode`

WASM (wabt wasm2wat) or WAT text, paged by lines; writes nothing.

- Eingabefelder:
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_wasm_exports`

Export list from WAT text or a .wat/.wasm file (offline).

- Eingabefelder:
  - `path` (string, optional)
  - `wat` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_wasm_imports`

WASM import list (b64 or path).

- Eingabefelder:
  - `b64` (string, optional)
  - `path` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_wasm_sections`

WASM section table (b64 or path).

- Eingabefelder:
  - `b64` (string, optional)
  - `path` (string, optional)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_wasm_validate`

Validate a .wasm module with wasm-validate (WABT).

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `arac`, `detay`, `ok`, `ozet`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `reaplus_web3_deep_inspect`

Deep Web3 offline analysis: Solana sBPF ELF (syscalls, Anchor, Base58 IDs) and EVM bytecode (EIP-1167 proxy, ERC-1967 storage slots, Solidity CBOR metadata, PUSH4 selectors).

- Eingabefelder:
  - `input` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_wheel_inspect`

Inspect Python wheels (.whl METADATA/WHEEL + cryptographic RECORD SHA-256 verification) and PyInstaller CArchive binaries.

- Eingabefelder:
  - `path` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_yara_scan`

Scan a file with native YARA-X (yr)/YARA or the built-in YARA-lite engine (text/hex/regex strings, nocase/wide/fullword, filesize, uintXX, counts, offsets, N of; unsupported syntax is an error, never a silent miss).

- Eingabefelder:
  - `path` (string, erforderlich)
  - `rules` (string, erforderlich)
- outputSchema: vorhanden (Felder: `details`, `ok`, `summary`, `tool`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `session_close`

Drop an application session and its event buffer.

- Eingabefelder:
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
- outputSchema: vorhanden (Felder: `closed`, `session_id`)
- annotations: vorhanden (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `session_list`

List application sessions held in this process.

- Eingabefelder: keine
- outputSchema: vorhanden (Felder: `sessions`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `session_open`

Open an application session for an engine. Returns session_id for later tool arguments.

- Eingabefelder:
  - `engine` (enum, erforderlich)
- outputSchema: vorhanden (Felder: `createdAt`, `engine`, `session_id`)
- annotations: vorhanden (destructiveHint=false, idempotentHint=false, openWorldHint=false, readOnlyHint=false)

### `static_info`

Report radare2 static-engine capabilities, r2 availability, and the open target (if any).

- Eingabefelder:
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
- outputSchema: vorhanden (Felder: `capabilities`, `engine`, `r2`, `session_id`, `target`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `strings`

Strings found in the binary (address, section, length, text).

- Eingabefelder:
  - `limit` (integer, optional) — Max strings returned (default 200).
  - `min_length` (integer, optional) — Keep strings with length >= this (default 0).
  - `offset` (integer, optional) — Skip this many matches (default 0).
  - `section` (string, optional) — Only strings from this section, e.g. ".rodata".
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
- outputSchema: vorhanden (Felder: `offset`, `session_id`, `strings`, `total`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

### `xrefs`

Cross-references to and/or from an address (code and data).

- Eingabefelder:
  - `address` (string | number, erforderlich) — Target address as hex ("0x400200"), decimal, or flag name ("entry0").
  - `direction` (enum, optional)
  - `session_id` (string, erforderlich) — Application session id. Not an MCP protocol session.
- outputSchema: vorhanden (Felder: `address`, `from`, `session_id`, `to`)
- annotations: vorhanden (openWorldHint=true, readOnlyHint=false)

## Resources

- `rea-plus://capabilities-safety` — Name: `capabilities-safety` — mimeType: `application/json` — Statik yetenek ve guvenlik kurallari ozeti (salt-okunur).
- `rea-plus://server-info` — Name: `server-info` — mimeType: `application/json` — Statik sunucu kimligi ve yuzey ozeti (salt-okunur).

## Prompts

- `android-triage` — Argumente: `focus` (optional), `path` (erforderlich) — jadx-based static triage flow for an APK (side-effect-free prompt).
- `binary-diff` — Argumente: `eski` (erforderlich), `focus` (optional), `yeni` (erforderlich) — Function diff and patch-review flow between two versions (side-effect-free prompt).
- `dotnet-malware-triage` — Argumente: `focus` (optional), `path` (erforderlich) — Static malware-triage flow for a .NET sample (side-effect-free prompt).
- `elf-linux-triage` — Argumente: `focus` (optional), `path` (erforderlich) — Static layout -> symbol -> gadget triage flow for an ELF target (side-effect-free prompt).
- `evidence-report` — Argumente: `focus` (optional), `path` (erforderlich) — Flow that turns an evidence bundle into a verified report (side-effect-free prompt).
- `packer-triage` — Argumente: `focus` (optional), `path` (erforderlich) — Sequential, static-first rea flow for packer/protection detection (side-effect-free prompt).
- `pe-crash-triage` — Argumente: `focus` (optional), `path` (erforderlich) — Triage -> static -> crash -> behavior flow for a PE target (side-effect-free prompt).

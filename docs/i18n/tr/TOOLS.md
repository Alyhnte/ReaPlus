# ReaPlus Araç Referansı

> Bu dosya Türkçe site için elle tutulan çeviridir; kaynak
> `docs/TOOLS.md` (üretilmiş İngilizce referans) ve `docs/i18n/en/TOOLS.md`.
> Yüzey değişince bu kopya elle güncellenir; üretici İngilizce `docs/TOOLS.md`
> yazar. Sayılar gerçek koşudan gelir:
> `npm run build && node scripts/generate-tool-reference.mjs --check`

## Özet

- Sunucu: `rea-plus` 0.26.0
- Toplam araç: 328
- Toplam resource: 2
- Toplam prompt: 7
- outputSchema taşıyan araç: 326
- annotations taşıyan araç: 328

## Araçlar

### `close_target`

Release the binary target (and its radare2 process) held by a session.

- Girdi alanları:
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: `closed`, `session_id`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_attach`

Attach by pid, or, on a frida session, connect to a listening Frida Gadget (gadget host:port) or a running mobile package on USB (usb + package). cdb and x64dbg pause on attach (break_on_entry=false resumes); frida cannot suspend, so the target keeps running and the reply says so. The target keeps running after debug_close.

- Girdi alanları:
  - `auto_analyze` (boolean, opsiyonel) — Run x64dbg auto-analysis after attaching (slower).
  - `break_on_entry` (boolean, opsiyonel) — Pause the debuggee right after attaching.
  - `gadget` (string, opsiyonel) — Frida Gadget listen address host:port. For targets that cannot be attached by pid.
  - `package` (string, opsiyonel) — Process or mobile package name. Defaults to Gadget. Required with usb.
  - `pid` (integer, opsiyonel) — Live process id. Required unless gadget or usb is set.
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
  - `usb` (boolean, opsiyonel) — Use the USB Frida device (phone or tablet) instead of a host:port Gadget.
- outputSchema: var (alanlar: `architecture`, `attached`, `engine`, `entry_point`, `mode`, `module_base`, `module_entry`, `path`, `pid`, `session_id`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_breakpoint`

Set, remove, or list breakpoints. address: hex, decimal, module!export, or an engine expression. Default type: software (cdb, x64dbg), hardware_execute (frida, its only type, main thread, 4 slots). condition: cdb uses MASM (@rcx==0x32), frida JavaScript over regs (parseInt(regs.rcx)===50), x64dbg its own expressions. size applies to data breakpoints.

- Girdi alanları:
  - `action` (enum, opsiyonel)
  - `address` (string | number, opsiyonel) — Required for set/remove; ignored for list.
  - `condition` (string, opsiyonel) — Break condition expression (set only).
  - `log_text` (string, opsiyonel) — Log text on hit (set only).
  - `name` (string, opsiyonel) — Breakpoint name (set only).
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
  - `size` (number | number | number | number, opsiyonel) — Watched bytes for hardware_read/write/access (default 1).
  - `type` (enum, opsiyonel)
- outputSchema: var
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_callstack`

Read the current thread's call stack (address, module, function per frame).

- Girdi alanları:
  - `max_frames` (integer, opsiyonel) — Max frames returned (default 50).
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: `frames`, `session_id`, `threadId`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `debug_close`

Close the session's debug target (cdb, frida or x64dbg). Launched targets are stopped; attached targets are detached and left running. Breakpoints are removed first.

- Girdi alanları:
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: `closed`, `session_id`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_code`

Live code: disassemble at an address (default: the stopped instruction pointer), assemble one instruction into memory (cdb and x64dbg), or run until an address. Requires confirm:true.

- Girdi alanları:
  - `action` (enum, zorunlu)
  - `address` (string | number, opsiyonel) — Address as hex ("0x140001000"), decimal, or an engine expression ("cip").
  - `confirm` (boolean, opsiyonel) — Must be true or the tool returns confirmation_required and does not touch the debuggee.
  - `count` (integer, opsiyonel) — Instruction count for disassemble (default 12).
  - `instruction` (string, opsiyonel) — Single instruction for assemble.
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_continue`

Resume the debuggee until the next breakpoint or exit. reason=running means no stop arrived within timeout_ms and the target is still running (use debug_wait or debug_pause). wait=false returns at once. Stops are also posted to events_pull.

- Girdi alanları:
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
  - `timeout_ms` (integer, opsiyonel) — How long to wait for a stop.
  - `wait` (boolean, opsiyonel) — Block until a stop (default true).
- outputSchema: var (alanlar: `address`, `reason`, `session_id`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_memory`

Live process memory: read, search, or dump. Requires confirm:true. Without it the call returns confirmation_required and does not touch the debuggee.

- Girdi alanları:
  - `action` (enum, zorunlu)
  - `address` (string | number, opsiyonel) — Read/dump address.
  - `confirm` (boolean, opsiyonel) — Must be true or the tool returns confirmation_required and does not touch the debuggee.
  - `length` (integer, opsiyonel) — Search length in bytes. Default: the whole main module without start_address, else 4096.
  - `max_results` (integer, opsiyonel)
  - `pattern` (string, opsiyonel) — Search pattern. Hex bytes, or ascii when search_type is ascii.
  - `search_type` (enum, opsiyonel)
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
  - `size` (integer, opsiyonel) — Byte count for read (default 64) or dump (default 256).
  - `start_address` (string | number, opsiyonel) — Address as hex ("0x140001000"), decimal, or an engine expression ("cip").
- outputSchema: var
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `debug_modules`

Modules and symbols of the live target. list: loaded modules. exports: exports of `module` matching `filter` (* wildcard). resolve: `symbol` as module!name to an address. symbol: which module and symbol an `address` belongs to.

- Girdi alanları:
  - `action` (enum, opsiyonel)
  - `address` (string | number, opsiyonel) — Address for symbol.
  - `filter` (string, opsiyonel) — Name pattern with * wildcards.
  - `limit` (integer, opsiyonel) — Max rows (default 200).
  - `module` (string, opsiyonel) — Module name for exports.
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
  - `symbol` (string, opsiyonel) — module!name for resolve.
- outputSchema: var
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `debug_open`

Open a PE target for live debugging on this session's debug engine (cdb, frida or x64dbg). Auto-detects x86/x64. With break_on_entry the debuggee stays paused: x64dbg on the entry point, cdb on the loader breakpoint (first debug_continue reaches the entry), frida suspended.

- Girdi alanları:
  - `auto_analyze` (boolean, opsiyonel) — Run x64dbg auto-analysis after loading (slower). x64dbg only.
  - `break_on_entry` (boolean, opsiyonel) — Stop at the entry point after loading.
  - `command_line_args` (string, opsiyonel) — Command line arguments for the debuggee.
  - `path` (string, zorunlu) — Filesystem path of the PE binary to debug.
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: `architecture`, `attached`, `engine`, `entry_point`, `mode`, `module_base`, `module_entry`, `opened`, `path`, `pid`, `session_id`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_pause`

Asynchronously break a running debuggee. Idempotent when already paused.

- Girdi alanları:
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: `address`, `reason`, `session_id`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_plugin`

Dump and anti-debug helpers. status: what is available (and Scylla/ScyllaHide files on x64dbg). dump: write the main module from memory to output_path with section headers unmapped; imports are not rebuilt. hide: clear the PEB debugger flags (cdb) or run x64dbg hide; frida is not a debugger and reports capability_unsupported. Requires confirm:true.

- Girdi alanları:
  - `action` (enum, zorunlu)
  - `confirm` (boolean, opsiyonel) — Must be true or the tool returns confirmation_required and does not touch the debuggee.
  - `output_path` (string, opsiyonel) — File written by dump.
  - `overwrite` (boolean, opsiyonel) — Allow dump to replace an existing file.
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_registers`

Read debuggee registers (general + flags; segment/debug optionally).

- Girdi alanları:
  - `include_debug` (boolean, opsiyonel) — Include debug registers.
  - `include_segment` (boolean, opsiyonel) — Include segment registers.
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: `debug`, `flags`, `general`, `segment`, `session_id`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `debug_state`

Report live debug state (running/paused/terminated + pause reason) and the open target, if any.

- Girdi alanları:
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `debug_step`

Single-step the debuggee (into or over calls) and report the new location.

- Girdi alanları:
  - `count` (integer, opsiyonel) — Steps to take (default 1).
  - `kind` (enum, opsiyonel)
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: `address`, `disassembly`, `function`, `kind`, `module`, `registers`, `session_id`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_thread`

Live threads: list, select, freeze, thaw, or read one thread's context. The id is the value returned by list (cdb index, x64dbg/frida OS thread id). Requires confirm:true. Frida has no suspend or switch API.

- Girdi alanları:
  - `action` (enum, zorunlu)
  - `confirm` (boolean, opsiyonel) — Must be true or the tool returns confirmation_required and does not touch the debuggee.
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
  - `thread_id` (integer, opsiyonel)
- outputSchema: var
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_time`

Checkpoint snapshot, the checkpoint timeline, and rewind of one checkpoint. A checkpoint is the active thread's registers, the thread list, the code window at the instruction pointer, the stack window, and any memory_regions given; rewind writes those back. Requires confirm:true.

- Girdi alanları:
  - `action` (enum, zorunlu)
  - `checkpoint_id` (string, opsiyonel)
  - `confirm` (boolean, opsiyonel) — Must be true or the tool returns confirmation_required and does not touch the debuggee.
  - `memory_regions` (object[], opsiyonel) — Data to capture too (globals, heap objects).
  - `memory_size` (integer, opsiyonel) — Bytes captured at the instruction pointer (default 64).
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
  - `stack_size` (integer, opsiyonel) — Bytes captured at the stack pointer (default 256, 0 skips).
- outputSchema: var
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_wait`

Wait for the next stop of a running debuggee without resuming a stopped one. Returns reason=running if none arrives within timeout_ms; an already stopped target is reported at once.

- Girdi alanları:
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
  - `timeout_ms` (integer, opsiyonel) — Wait window (default 10000).
- outputSchema: var (alanlar: `address`, `reason`, `session_id`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `debug_watch`

Who touches this address: arm a hardware data breakpoint, resume, record up to max_hits accesses (instruction after the access, symbol, thread, stack, new value), resume after each, then remove it. Leaves the target running unless it stopped for something else. Requires confirm:true.

- Girdi alanları:
  - `access` (enum, opsiyonel) — Default write.
  - `address` (string | number, zorunlu) — Watched address (size-aligned).
  - `confirm` (boolean, opsiyonel) — Must be true; otherwise confirmation_required.
  - `max_hits` (integer, opsiyonel) — Stop after this many hits (default 5).
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
  - `size` (number | number | number | number, opsiyonel) — Watched bytes (default 4).
  - `timeout_ms` (integer, opsiyonel) — Observation window (default 5000).
- outputSchema: var (alanlar: `access`, `address`, `ended`, `engine`, `hits`, `session_id`, `size`, `target_state`, `total_hits`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `disassemble`

Disassemble instructions at an address (linear, `count` ops) or a whole function. Defaults to the entry function.

- Girdi alanları:
  - `address` (string | number, opsiyonel) — Target address as hex ("0x400200"), decimal, or flag name ("entry0").
  - `count` (integer, opsiyonel) — Max ops (default 32 at an address; a function is listed whole unless given).
  - `function` (string, opsiyonel) — Function name or address, e.g. "entry0".
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: `count`, `location`, `ops`, `session_id`, `text`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `dump`

Read raw bytes at an address as hexdump text or a JSON byte array.

- Girdi alanları:
  - `address` (string | number, zorunlu) — Target address as hex ("0x400200"), decimal, or flag name ("entry0").
  - `format` (enum, opsiyonel)
  - `length` (integer, opsiyonel) — Bytes to read (default 128).
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: `address`, `bytes`, `format`, `length`, `session_id`, `text`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `events_pull`

Pull events stored for one application session since a sequence number. This does not subscribe to push notifications.

- Girdi alanları:
  - `after` (integer, opsiyonel) — Return events with seq greater than this.
  - `limit` (integer, opsiyonel)
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: `events`, `retainedFrom`, `session_id`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `explain`

Short Turkish explanation of an assembly window: what the region does, where it jumps, and which calls notify the user or the system. Pass instructions already disassembled, or a session_id. A live debug session is read only when confirm is true. Call this when the user asks what the assembly means.

- Girdi alanları:
  - `address` (string | number, opsiyonel) — Address to disassemble when instructions are omitted.
  - `confirm` (boolean, opsiyonel) — Required only when explain itself disassembles a live debug session. Pasted instructions skip this.
  - `count` (integer, opsiyonel) — How many instructions to read (default 16).
  - `instructions` (object[], opsiyonel) — Already fetched ops. When set, the debugger is not called.
  - `session_id` (string, opsiyonel) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: `atlamalar`, `bildirimler`, `cagrilar`, `dil`, `gosterilen`, `kaynak`, `komut_sayisi`, `ozet`, `satirlar`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `get_cfg`

Control-flow graph of a function as JSON and/or Graphviz DOT. Defaults to the entry function.

- Girdi alanları:
  - `address` (string | number, opsiyonel) — Target address as hex ("0x400200"), decimal, or flag name ("entry0").
  - `format` (enum, opsiyonel)
  - `function` (string, opsiyonel) — Function name or address, e.g. "entry0".
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: `dot`, `function`, `json`, `location`, `session_id`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `health`

Report bridge liveness. Does not touch a debugger engine.

- Girdi alanları: yok
- outputSchema: var (alanlar: `name`, `protocol`, `sessions`, `status`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `open_target`

Open a binary target for static analysis in a radare2 session. Only mode 'static' is supported; anything else is a capability error. Requires r2 on PATH.

- Girdi alanları:
  - `mode` (string, opsiyonel) — Analysis mode. Only "static" is supported.
  - `path` (string, zorunlu) — Filesystem path of the binary to analyze.
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: `engine`, `mode`, `opened`, `path`, `session_id`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `prerequisites`

Check the programs Conduit uses (radare2, x64dbg, cdb, Python, Frida, Graphviz, ScyllaHide). Missing ones include a download URL and where to put the files. The bridge does not download them. Call this when a tool is missing or before choosing an engine.

- Girdi alanları: yok
- outputSchema: var (alanlar: `araclar`, `ozet`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=true, readOnlyHint=true)

### `reaplus_adb_app_info`

Installed app on a device (read-only): version, APK paths incl. splits, pid, debuggable, permission states.

- Girdi alanları:
  - `paket` (string, zorunlu)
  - `seri` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_devices`

List of connected devices (bounded paging).

- Girdi alanları:
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
- outputSchema: var (alanlar: `arac`, `cihazTurleri`, `cihazlar`, `limit`, `offset`, `ok`, `toplam`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_install`

Install an APK on a connected device (adb install -r). Changes the device.

- Girdi alanları:
  - `apk_path` (string, zorunlu)
  - `seri` (string, opsiyonel)
- outputSchema: var (alanlar: `apk`, `arac`, `ok`, `sonuc`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_logcat`

Device logcat: newest lines by default (offset reads from the start); filter by package, pid or level.

- Girdi alanları:
  - `offset` (integer, opsiyonel)
  - `paket` (string, opsiyonel)
  - `pid` (integer, opsiyonel)
  - `satir` (integer, opsiyonel)
  - `seri` (string, opsiyonel)
  - `seviye` (enum, opsiyonel)
- outputSchema: var (alanlar: `arac`, `offset`, `ok`, `pid`, `satirlar`, `toplam_satir`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_ls`

List a remote directory via adb shell ls (bounded paging).

- Girdi alanları:
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `path` (string, zorunlu)
  - `seri` (string, opsiyonel)
- outputSchema: var (alanlar: `arac`, `girdiler`, `limit`, `offset`, `ok`, `toplam`, `yol`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_packages`

List of installed packages (scope + bounded paging).

- Girdi alanları:
  - `filtre` (string, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `scope` (enum, opsiyonel)
  - `seri` (string, opsiyonel)
- outputSchema: var (alanlar: `arac`, `limit`, `offset`, `ok`, `paketler`, `scope`, `toplam`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_pull`

Run adb pull into a local file (REA_ADB_BIN or adb on PATH).

- Girdi alanları:
  - `out` (string, zorunlu)
  - `remote` (string, zorunlu)
  - `seri` (string, opsiyonel)
- outputSchema: var (alanlar: `arac`, `bayt`, `cikis`, `ok`, `uzak`, `yerel`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_screencap`

Save a screenshot of the connected Android device to out.

- Girdi alanları:
  - `out` (string, zorunlu)
  - `seri` (string, opsiyonel)
- outputSchema: var (alanlar: `arac`, `bayt`, `ok`, `yol`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_afl_fuzz`

Fuzz a program with AFL++. EXECUTES THE TARGET. Accepts a C/C++ source file (compiled with afl-cc) or a Linux ELF (QEMU mode); uses local afl-fuzz or the aflplusplus/aflplusplus Docker image. Returns the saved crash inputs. REAFZ test targets run in the built-in mutator.

- Girdi alanları:
  - `args` (string[], opsiyonel) — Target arguments; @@ is replaced by the input file (default: stdin)
  - `path` (string, zorunlu)
  - `seconds` (integer, opsiyonel)
  - `seeds` (string, opsiyonel) — Seed file or folder
- outputSchema: var (alanlar: `arac`, `crashes`, `engine`, `execs_done`, `hangs`, `ok`, `paths_found`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_analysis_settings`

Effective analysis settings from the real env parsers (per-section errors, no silent defaults).

- Girdi alanları: yok
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_analysis_settings_validate`

Validate proposed setting changes with the real parsers (never mutates process.env).

- Girdi alanları:
  - `changes` (object, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_axml_inspect`

[FAST OFFLINE, NO JAVA] Pure-TS Android Binary XML (AXML) and resources.arsc decoder from APK, raw AndroidManifest.xml or raw resources.arsc.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_dinamik_recete`

Android dynamic-analysis recipe for an APK: real package name, host tool/AVD/device probe. Nothing is run on the device.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `ok`, `recete`, `yoklama`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_android_forensics_inspect`

Inspect Android .ab backup archives (zlib TAR) and offline Android bugreports (sections, services, crashes) without adb.

- Girdi alanları:
  - `limit` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_jni`

Extract static JNI bindings from native source text (offline).

- Girdi alanları:
  - `dosya` (string, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_jni_map`

[FAST OFFLINE, NO JAVA] Pure-TS APK/DEX ACC_NATIVE <-> embedded .so ELF JNI bridge mapper (Java_* matches, JNI_OnLoad dynamic libs, orphan exports, security posture classes).

- Girdi alanları:
  - `max_dex_classes` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_manifest_audit`

Manifest risk list for an APK: exported components, deep links, network security config, cleartext, debuggable, backup.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_recete_dogrula`

Dry-run validation of an Android dynamic-analysis recipe.

- Girdi alanları:
  - `text` (string, zorunlu) — Recipe JSON from reaplus_android_dinamik_recete
- outputSchema: var (alanlar: `adim_sayisi`, `arac`, `ok`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_angr_explore`

Symbolically explore a program. Real binaries run through angr (needs Python with angr; set REA_ANGR_PYTHON to pick the interpreter) with optional find/avoid addresses; REAVM test programs run in the built-in interpreter.

- Girdi alanları:
  - `avoid` (string, opsiyonel)
  - `find` (string, opsiyonel)
  - `path` (string, zorunlu)
  - `timeout_sec` (integer, opsiyonel)
- outputSchema: var (alanlar: `arac`, `arch`, `constraints`, `engine`, `entry`, `found_stdin`, `ok`, `paths`, `stashes`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_anti_analysis_scan`

[FAST OFFLINE] Detect Anti-Debug (PEB/NtQuery/ptrace/TracerPid), Anti-Frida, Anti-VM/Sandbox (VMware/VBox/KVM/CPUID/RDTSC) and Anti-Root/Jailbreak indicators with offsets and score.

- Girdi alanları:
  - `max_bytes` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_aot_detect`

NativeAOT signals scanned in the PE (b64dosya or path).

- Girdi alanları:
  - `b64dosya` (string, opsiyonel)
  - `metin` (string, opsiyonel)
  - `path` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_aot_objc`

ObjC message syntax in text or a binary (path).

- Girdi alanları:
  - `path` (string, opsiyonel)
  - `text` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_aot_profile`

AOT/ObjC/Swift string scan of the binary plus the CLR runtime header when the PE COM directory points at a COR20 header. major, minor, flags, and entryPoint come from that header. iskelet stays true because ObjC and Swift remain string scans.

- Girdi alanları:
  - `b64dosya` (string, opsiyonel)
  - `metin` (string, opsiyonel)
  - `path` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_aot_swift`

Swift mangled symbols in text or a binary (path).

- Girdi alanları:
  - `path` (string, opsiyonel)
  - `text` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_api_hash_emu`

[FAST OFFLINE] 180+ Win32/NTAPI hash resolver (ROR13/ROR7/DJB2/FNV1a/CRC32/SDBM) + isolated gas-limited pure-TS x86/x64 decryptor micro-emulator.

- Girdi alanları:
  - `hex_code` (string, opsiyonel)
  - `max_steps` (integer, opsiyonel)
  - `mode` (enum, opsiyonel)
  - `names` (string[], opsiyonel)
  - `offset` (integer, opsiyonel)
  - `path` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apk_diff`

Diff two APKs: permissions, components, DEX classes/methods, native libs, files and signer certificates.

- Girdi alanları:
  - `a` (string, zorunlu)
  - `b` (string, zorunlu)
  - `limit` (integer, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apk_signature`

APK signature schemes v1/v2/v3/v3.1, signer certificate SHA-256 and Janus/layout anomalies. Reads structure only; does NOT cryptographically verify (use apksigner).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apk_splits`

Read split APK roles and zip entry counts from a directory. Does not run apktool.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `apkler`, `arac`, `dizin`, `ok`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apktool_build`

Rebuild an APK from a decoded directory. The output is UNSIGNED (sign before installing).

- Girdi alanları:
  - `dir` (string, zorunlu)
  - `out` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `ciktiApk`, `ok`, `proje`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_caps`

Check whether apktool is available.

- Girdi alanları: yok
- outputSchema: var (alanlar: `aapt2`, `aapt2Tamam`, `apktool`, `arac`, `ok`, `surumGozlem`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_decode`

APK decode (resources + smali). Overwrites an existing out directory (-f).

- Girdi alanları:
  - `apk_path` (string, zorunlu)
  - `frame_dir` (string, opsiyonel)
  - `out` (string, zorunlu)
- outputSchema: var (alanlar: `apk`, `arac`, `ciktiDir`, `ok`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_framework`

Install a framework APK (system package id). App APKs are refused unless frame_dir isolates the install.

- Girdi alanları:
  - `frame_dir` (string, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `apk`, `arac`, `frame_dir`, `ok`, `paket_kimligi`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_info`

Versions of the installed apktool and aapt2.

- Girdi alanları: yok
- outputSchema: var (alanlar: `aapt2`, `arac`, `ok`, `surum`, `surumGozlem`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_resources`

List apktool res/values locale tables with bounded paging.

- Girdi alanları:
  - `limit` (integer, opsiyonel)
  - `locale` (string, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `projeDir` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_app_graph`

Project an application graph from supplied nodes/edges JSON (bounded).

- Girdi alanları:
  - `text` (string, zorunlu) — JSON {nodes: [{id, kind?}], edges: [{from, to, kind?}]} or {sources: [name]}
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apple_bundle`

Layout of an Apple .app bundle.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apple_macho`

Mach-O sihir + dyld listesi.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apple_plist`

Read the keys of an Info.plist.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_archive_extract`

Extract one entry from an APK/HAP/IPA/VSIX/wheel/ZIP to a new path (zip-slip safe, never overwrites).

- Girdi alanları:
  - `entry` (string, zorunlu)
  - `out` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=true, readOnlyHint=false)

### `reaplus_artifact_query`

[ZERO-LOSS MEMORY] Filter, grep, paginate, or cluster ('cluster') SHA-256 verified retained artifacts.

- Girdi alanları:
  - `artifact_id` (string, zorunlu)
  - `artifact_ids` (string[], opsiyonel)
  - `grep` (string, opsiyonel)
  - `imported_node_id` (string, opsiyonel)
  - `key` (string, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `path_prefix` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_asar_extract`

Extract an Electron ASAR (one entry to a file, or everything into a new directory); traversal and links are skipped.

- Girdi alanları:
  - `entry` (string, opsiyonel)
  - `out` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=true, readOnlyHint=false)

### `reaplus_auditlog_inspect`

Parse an auditd text log offline: record types and counts, events grouped by serial (syscall, uid, auid, exe, argv, paths, success) and timestamps.

- Girdi alanları:
  - `limit` (integer, opsiyonel) — Events returned (default 50)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `dosya`, `ok`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_authenticode_verify`

Verify Authenticode validity incl. catalog signatures and certificate chain (Windows Get-AuthenticodeSignature).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `dosya`, `gecerli`, `ok`, `signature_type`, `status`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_autopilot`

[START HERE / AUTO-PILOT] Autonomous single-call offline triage across 25+ file, archive, mobile, firmware, ML, Web3, game, crash, and directory scenarios. Runs all safe offline tools at 0 extra LLM tokens, correlates a 0-100 risk score, recommends Top-K MoE experts, and raises structured needs_agent_decision escalations only when agent reasoning or permission is needed.

- Girdi alanları:
  - `goal` (string, opsiyonel)
  - `include_evidence` (boolean, opsiyonel)
  - `max_dir_targets` (integer, opsiyonel)
  - `path` (string, zorunlu)
  - `svd_xml` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_beam_inspect`

Inspect an Erlang BEAM file offline: FOR1/BEAM chunk table with truncation flag.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `dosya`, `ok`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_behavior_full`

One behaviour report from API events (and optional network events).

- Girdi alanları:
  - `api` (string, zorunlu) — JSON array of {api, args?, zaman?} or {no: syscall number, zaman?}
  - `net` (string, opsiyonel) — JSON array of {kaynak, zaman, detay}
- outputSchema: var (alanlar: `bulgular`, `cizelge`, `ok`, `ozet`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_behavior_timeline`

Sort behaviour events by time and summarize them per source.

- Girdi alanları:
  - `olaylar` (string, zorunlu) — JSON array of {kaynak: "api"|"syscall"|"net"|"dosya"|"process", zaman: number or ISO time, detay: text}
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_best_motor`

Pick the best engine for a target type (pe, elf, macho, apk, dex, wasm, evm, firmware, browser) from the candidates, by a fixed score table. Unknown engine names are rejected.

- Girdi alanları:
  - `adaylar` (string[], zorunlu) — Candidate engine names, e.g. ["ghidra","ida"]
  - `tip` (string, zorunlu) — Target type, e.g. pe
- outputSchema: yok
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_binary_gadgets`

Scan the executable sections of an x86/x86-64 ELF or PE for ROP/JOP gadgets (filter, paging).

- Girdi alanları:
  - `filtre` (string, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `max_insns` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_binary_hardening`

Cross-format (PE/ELF/Mach-O) mitigations, 0-100 score, risks, adjustable table budget.

- Girdi alanları:
  - `max_table_entries` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_bindiff_fonksiyonlar`

Functions of a PE/ELF file with address, size and hash (boundaries from .pdata or ELF symbols, else ret bytes).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `bicim`, `dosya`, `fonksiyonlar`, `istatistik`, `ok`, `sayi`, `sembollu`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_bindiff_karsilastir`

Function-level diff of two PE/ELF builds: added, removed, changed and identical functions (.pdata or symbol boundaries).

- Girdi alanları:
  - `new_path` (string, opsiyonel)
  - `old_path` (string, opsiyonel)
  - `text` (string, opsiyonel) — Alternative: JSON {"eski": path, "yeni": path}
- outputSchema: var (alanlar: `arac`, `aynen`, `cikarilan`, `degisen`, `eklenen`, `eski`, `istatistik`, `ok`, `ozet`, `yeni`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_browser_caps`

Check whether a browser is available for the browser tools.

- Girdi alanları: yok
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_click`

Open a page, click a selector, return the post-click state; optional screenshot (out).

- Girdi alanları:
  - `max_chars` (integer, opsiyonel)
  - `out` (string, opsiyonel)
  - `selector` (string, zorunlu)
  - `url` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_compare`

Compare offline HAR captures or PNG screenshots (region diff + optional diff image).

- Girdi alanları:
  - `a` (string, zorunlu)
  - `b` (string, zorunlu)
  - `diff_image_path` (string, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `regions` (object[], opsiyonel)
  - `threshold` (integer, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_browser_har_import`

HAR import (offline summary + retained paging).

- Girdi alanları:
  - `detail` (enum, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_nav`

Open a page: title, final URL, capped HTML; optional screenshot (out). Uses REA_CDP_URL when set, else headless Chromium.

- Girdi alanları:
  - `max_chars` (integer, opsiyonel)
  - `out` (string, opsiyonel)
  - `url` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_scenario`

Run goto/click/type/wait steps in one browser session. text: JSON array of {action,target,value,ms} or {steps,dryRun}.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_shot`

Save a full-page screenshot of a URL to out.

- Girdi alanları:
  - `out` (string, zorunlu)
  - `url` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_targets`

List CDP targets from the configured endpoint (no browser launch).

- Girdi alanları: yok
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_byte_entropy`

Sliding-window Shannon entropy, chi-square randomness, per-section entropy, and packed/encrypted region detection.

- Girdi alanları:
  - `path` (string, zorunlu)
  - `threshold` (number, opsiyonel)
  - `window_size` (integer, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_capability_matrix`

[FAST OFFLINE] CAPA-Lite behavioral & MITRE ATT&CK engine: correlates PE/ELF/Mach-O/APK APIs, permissions, crypto & anti-analysis into 35+ multi-indicator techniques.

- Girdi alanları:
  - `max_bytes` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_case`

Case file per target: add findings with severity, code, test and artifact_id evidence; then show, bundle (evidence bundle), ledger (obligations) or report (Markdown).

- Girdi alanları:
  - `action` (enum, zorunlu)
  - `artifact_id` (string, opsiyonel) — art_ id of a retained tool result
  - `code` (string, opsiyonel)
  - `finding` (string, opsiyonel) — Finding title (add)
  - `note` (string, opsiyonel)
  - `severity` (enum, opsiyonel)
  - `target` (string, zorunlu) — Target file path or its SHA-256
  - `test` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, openWorldHint=false, readOnlyHint=false)

### `reaplus_config_suggest`

MCP client config for this server: absolute server path and the env variables of the given (or detected) engines.

- Girdi alanları:
  - `bulunan` (string[], opsiyonel) — Engine or env names; omit to probe this machine
- outputSchema: var (alanlar: `snippet`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_console_yakala`

Console messages of a page, collected for sure_ms.

- Girdi alanları:
  - `sure_ms` (integer, opsiyonel) — Listening time, default 1000
  - `url` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_coverage`

Coverage ratio: examined items out of total.

- Girdi alanları:
  - `incelenen` (integer, zorunlu)
  - `toplam` (integer, zorunlu)
- outputSchema: var (alanlar: `arac`, `kalan`, `ok`, `oran`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_append`

Append one crash event to a list and return the new list (details.olaylar) for the next call.

- Girdi alanları:
  - `olay` (string, zorunlu) — One event object as JSON
  - `olaylar` (string, zorunlu) — JSON array of {signal, pc, regs?: {name: value}, time?, note?}; [] to start
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_hint`

Root-cause hints for crash events: most frequent signal@pc, null dereference, poisoned registers, signal meaning.

- Girdi alanları:
  - `olaylar` (string, zorunlu) — JSON array of {signal, pc, regs?: {name: value}, time?, note?}
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_kayit_parse`

Parse a recorded crash log (text, or a single-line path): signal, threads, frames and register dump lines. Nothing is executed.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `ok`, `registerlar`, `sinyal`, `threadSayisi`, `threadler`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_ozet`

Short summary of a recorded crash log (text or path): signal, thread count, first frame of the crashed thread, register count.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `ilkFrame`, `ok`, `registerSayisi`, `sinyal`, `threadSayisi`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_timeline`

One line per crash event, sorted by time when every event has one.

- Girdi alanları:
  - `olaylar` (string, zorunlu) — JSON array of {signal, pc, regs?: {name: value}, time?, note?}
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crypto_constants`

[FAST OFFLINE] Findcrypt-style scanner for 20+ crypto tables/IVs (AES S-Box, ChaCha20, SHA-256/512, MD5, CRC32, Blowfish, DES, SM4, TEA/XTEA, Curve25519, Base64) with PE section/RVA mapping.

- Girdi alanları:
  - `max_bytes` (integer, opsiyonel)
  - `max_hits` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_cutter_caps`

Check whether Rizin/Cutter is available.

- Girdi alanları: yok
- outputSchema: var (alanlar: `arac`, `motorlar`, `ok`, `pdc`, `surum`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_decompile`

Pseudo-code via rz-ghidra/pdc/radare2 pdc; falls back to disassembly (see kaynak).

- Girdi alanları:
  - `addr` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `addr`, `arac`, `hedef`, `kaynak`, `kod`, `not`, `ok`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_disasm`

Rizin/Cutter disassembly at addr.

- Girdi alanları:
  - `addr` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `addr`, `arac`, `hedef`, `ok`, `ops`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_funcs`

List the functions of a binary with Rizin/Cutter.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `fonksiyonlar`, `hedef`, `ok`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_strings`

[EXTERNAL] Cutter/rizin string list, paged (prefer reaplus_file_strings for fast offline strings).

- Girdi alanları:
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `hedef`, `offset`, `ok`, `strings`, `toplam`, `truncated`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_xrefs`

Cross-references to addr, via Rizin/Cutter.

- Girdi alanları:
  - `addr` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `addr`, `arac`, `hedef`, `ok`, `xrefs`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_deb_inspect`

Inspect a Debian .deb package offline: ar members and control.tar file list. Does not extract or install.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `dosya`, `ok`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_devicetree_inspect`

Inspect a devicetree blob (DTB) offline: node names and properties with bounds checks.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `dosya`, `ok`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dex_search`

Java-free DEX search in an APK or .dex: classes, methods, strings, and bytecode xrefs (invoke / const-string).

- Girdi alanları:
  - `kind` (enum, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `path` (string, zorunlu)
  - `query` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_diff_match`

Function matching; a and b are JSON arrays of names or {name, sig?, body?}.

- Girdi alanları:
  - `a` (string, zorunlu)
  - `b` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_diff_summary`

Added/removed/changed names; a and b are JSON arrays of names or {name, sig?, body?}.

- Girdi alanları:
  - `a` (string, zorunlu)
  - `b` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_doctor_probe`

Which analysis engines are installed (env override, PATH, known folders) and how to install the missing ones. Runs nothing unless versions is true.

- Girdi alanları:
  - `engines` (string[], opsiyonel) — Engine names; omit for all
  - `versions` (boolean, opsiyonel) — Also run each engine's version command
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dos_com`

Detect whether a file is a DOS COM program.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dos_int21`

INT 21h call offsets and AH values (b64 or path).

- Girdi alanları:
  - `b64` (string, opsiyonel)
  - `path` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dos_mz`

MZ header: CS:IP, SS:SP, relocations, e_lfanew (b64 or path).

- Girdi alanları:
  - `b64` (string, opsiyonel)
  - `path` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dos_psp`

PSP struct parse (b64 or path).

- Girdi alanları:
  - `b64` (string, opsiyonel)
  - `path` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dosya_izi`

Files written and read, extracted from recorded API events.

- Girdi alanları:
  - `text` (string, zorunlu) — JSON array of {api, args?, path?, key?}
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dotnet_cil`

CIL method dump with type names and IL bodies (paged).

- Girdi alanları:
  - `filtre` (string, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `assembly`, `dosya`, `filtre`, `govdeler`, `method_sayisi`, `methods`, `not`, `ok`, `truncated`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_dotnet_cil_inspect`

[FAST OFFLINE] Pure-TS ECMA-335 .NET metadata + CIL opcode disassembler (#US strings, MethodDef IL, obfuscators) and Unity IL2CPP global-metadata.dat literal extractor.

- Girdi alanları:
  - `max_methods` (integer, opsiyonel)
  - `max_us_strings` (integer, opsiyonel)
  - `method_filter` (string, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dotnet_metadata`

Assembly name/version, references, P/Invoke modules, type and method names from the ECMA-335 tables.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `assembly`, `clr`, `dosya`, `methods`, `not`, `ok`, `referanslar`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_dump_triage`

Triage a Windows crash dump with cdb !analyze -v: exception or bugcheck, faulting stack, failure bucket and modules. Offline unless symbol_server is true.

- Girdi alanları:
  - `path` (string, zorunlu)
  - `symbol_server` (boolean, opsiyonel) — Download symbols from the Microsoft symbol server
  - `symbols` (string, opsiyonel) — Local symbol folder
  - `timeout_ms` (integer, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dwarf_ozet`

Summary of the DWARF debug information of an ELF.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `dosya`, `fonksiyonAdlari`, `ok`, `subprogramSayisi`, `unitSayisi`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_electron_fuses`

Read Electron fuse wire bytes after the fuse sentinel. Does not launch Electron.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `declaredLength`, `dosya`, `eksikFuseler`, `fuses`, `kapsama`, `not`, `ok`, `surum`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_electron_ipc`

Extract static IPC channels from Electron source text (offline, no execution).

- Girdi alanları:
  - `dosya` (string, opsiyonel)
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_electron_window`

Classify BrowserWindow option keys and flag unsafe webPreferences. Does not open a window.

- Girdi alanları:
  - `text` (string, zorunlu) — BrowserWindow options as a JSON object
- outputSchema: var (alanlar: `arac`, `bilinen`, `bilinmeyen`, `calisiyor`, `ok`, `uyarilar`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_elf_deep`

Deep ELF inspection: Notes, PT_DYNAMIC symbols, load bases, Linux .ko, ABI profile, debuglink CRC32.

- Girdi alanları:
  - `candidate_path` (string, opsiyonel)
  - `max_candidate_bytes` (integer, opsiyonel)
  - `max_symbols` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evidence_bundle`

Assemble a tamper-evident evidence bundle from items (inline text or ev_ references) and the retained entries they reference.

- Girdi alanları:
  - `ogeler` (string, zorunlu) — JSON array of {ad: name, inline?: short text, ref?: "ev_..."}
  - `sakli` (string, opsiyonel) — JSON array of retained {id: "ev_...", sha256, bytes, mime}; default []
- outputSchema: var (alanlar: `digest`, `items`, `retained`, `tools_sha256`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evidence_markdown`

Verify a reaplus_evidence_bundle JSON and render a deterministic redacted Markdown triage report.

- Girdi alanları:
  - `text` (string, zorunlu)
  - `title` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evidence_verify`

Check the digests of an evidence bundle.

- Girdi alanları:
  - `text` (string, zorunlu) — Bundle JSON as returned by reaplus_evidence_bundle
- outputSchema: var (alanlar: `ok`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evm_disasm`

EVM bytecode disassembly (hex, or path to hex/raw bytecode).

- Girdi alanları:
  - `hex` (string, opsiyonel)
  - `path` (string, opsiyonel)
- outputSchema: var (alanlar: `arac`, `detay`, `ok`, `ozet`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evm_selector`

EVM 4-byte selector (keccak, offline); parameter names are stripped and uint/int canonicalized.

- Girdi alanları:
  - `sig` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evm_selectors`

EVM selectors from the dispatcher pattern (hex or path).

- Girdi alanları:
  - `hex` (string, opsiyonel)
  - `path` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evm_stats`

EVM opcode statistics (hex or path).

- Girdi alanları:
  - `hex` (string, opsiyonel)
  - `path` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evtx_inspect`

Decode a Windows Event Log (.evtx) offline: EventID, provider, channel, computer and EventData per record, EventID counts and security highlights (also reads Kubernetes audit logs).

- Girdi alanları:
  - `event_id` (integer, opsiyonel) — Return only this EventID
  - `limit` (integer, opsiyonel) — Records returned (default 100)
  - `offset` (integer, opsiyonel) — Skip this many matching records
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_expert_gate`

[MOE GATE] Activate Top-K domain experts (covering every ReaPlus tool) by natural-language intent, target path, or explicit expert IDs. Returns only the active expert tool schemas for reaplus_expert_run without bloating context.

- Girdi alanları:
  - `experts` (string[], opsiyonel)
  - `intent` (string, opsiyonel)
  - `path` (string, opsiyonel)
  - `top_k` (integer, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_expert_run`

[MOE EXECUTOR] WARNING: this runs the named tool, including tools that write files, start programs or touch live processes. Check the 'tool' argument before approving. Execute any ReaPlus domain expert tool on demand (even when hidden in REA_TOOLSETS=moe) through the full security, arg-normalization, error-recovery, and zero-loss artifact spillover pipeline.

- Girdi alanları:
  - `arguments` (object, opsiyonel)
  - `tool` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_fallback`

Chain to try when an engine is missing. Without mevcut, installed engines are detected on this machine.

- Girdi alanları:
  - `birincil` (string, zorunlu) — Preferred engine, e.g. ghidra
  - `mevcut` (string[], opsiyonel) — Available engines; omit to probe
- outputSchema: yok
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_file_strings`

[FAST OFFLINE] Bounded ASCII/UTF-16LE string extractor with automatic IOC categorization (URLs redacted, IPs, paths, APIs) and paging.

- Girdi alanları:
  - `include_utf16` (boolean, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `min_length` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `path` (string, zorunlu)
  - `pattern` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_firmware_caps`

Probe firmware extractors (binwalk, unblob) and offline readers on this host.

- Girdi alanları: yok
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_firmware_extract`

Extract a firmware image with unblob or binwalk. Linux host only; writes <path>.extracted.

- Girdi alanları:
  - `path` (string, zorunlu)
  - `timeout_s` (integer, opsiyonel)
  - `tool` (enum, opsiyonel)
- outputSchema: var (alanlar: `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_firmware_fs_inspect`

Inspect firmware/containers offline: romfs, ISO9660+RockRidge, SquashFS, cpio (list + extract_path for romfs/cpio/SquashFS), Intel IFD, Coreboot, TRX, OTA, FPGA, Chromium .pak.

- Girdi alanları:
  - `extract_path` (string, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_firmware_handoff`

Verify a firmware image (size, SHA-256, detected formats) and hand it off to a Linux agent.

- Girdi alanları:
  - `neden` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `handoff`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_firmware_mmio_scan`

Scan raw firmware/ELF for ARM64 MOVZ/MOVK and 32-bit literal MMIO peripheral addresses with optional CMSIS-SVD XML register mapping.

- Girdi alanları:
  - `limit` (integer, opsiyonel)
  - `path` (string, zorunlu)
  - `svd_xml` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_aot_header`

Dart snapshot header (f5f5dcdc): kind, version hash, features.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_blutter`

Dart analysis via Blutter (lib/<abi> directory, libapp.so or APK; honest error if missing).

- Girdi alanları:
  - `path` (string, zorunlu)
  - `timeout_s` (integer, opsiyonel)
- outputSchema: var (alanlar: `izler`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_payload`

Locate the Flutter payload files of an app.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `izler`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_scan`

Look for Flutter/Dart traces in an app.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `buildId`, `dartMi`, `motor`, `ok`, `summary`, `tool`, `tur`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_snapshot`

Flutter AOT snapshot info: symbols, snapshot kind, 32-char version hash and features.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `dartMi`, `dartSurumu`, `details`, `izolasyon`, `magic`, `ok`, `summary`, `tool`, `tur`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_frida_api`

Trace calls (name, 4 raw args, retval) for a while. desen: * (imports of the program), module, function or module!function, with * wildcards.

- Girdi alanları:
  - `desen` (string, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `pid` (integer, zorunlu)
  - `sure_ms` (integer, opsiyonel)
- outputSchema: var (alanlar: `arac`, `cagrilar`, `eslesen_islev`, `kancali_islev`, `kirpildi`, `ok`, `pid`, `sayi`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_cond`

Watch calls reaching adres until the JavaScript condition over regs holds (e.g. parseInt(regs.rcx)===5); returns the registers of that hit. The target is not stopped.

- Girdi alanları:
  - `adres` (string, zorunlu)
  - `kosul` (string, zorunlu)
  - `max_hit` (integer, opsiyonel)
  - `pid` (integer, zorunlu)
  - `sure_ms` (integer, opsiyonel)
- outputSchema: var (alanlar: `adres`, `arac`, `hitSayisi`, `ok`, `pid`, `registers`, `tid`, `tuttu`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_hook`

Hook one function (module!export or address) for a while and record calls with typed arguments, return value and caller.

- Girdi alanları:
  - `args` (enum[], opsiyonel)
  - `backtrace` (boolean, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `pid` (integer, zorunlu)
  - `ret` (enum, opsiyonel)
  - `sure_ms` (integer, opsiyonel)
  - `target` (string, zorunlu)
- outputSchema: var (alanlar: `address`, `arac`, `calls`, `count`, `ok`, `pid`, `target`, `truncated`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_pause`

Suspend the target process (NtSuspend).

- Girdi alanları:
  - `pid` (integer, zorunlu)
- outputSchema: var (alanlar: `arac`, `durum`, `ok`, `pid`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_resume`

Resume a process that was suspended (pid).

- Girdi alanları:
  - `pid` (integer, zorunlu)
- outputSchema: var (alanlar: `arac`, `durum`, `ok`, `pid`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_stalker`

Trace the calls of one thread (default: the first) with Stalker; returns raw targets and a per-symbol count.

- Girdi alanları:
  - `limit` (integer, opsiyonel)
  - `pid` (integer, zorunlu)
  - `sure_ms` (integer, opsiyonel)
  - `tid` (integer, opsiyonel)
- outputSchema: var (alanlar: `arac`, `cagrilar`, `kirpildi`, `ok`, `ozet`, `pid`, `sayi`, `tid`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_step`

Single-step one instruction: waits until a thread executes adres, returns the address the CPU really went to and registers before/after.

- Girdi alanları:
  - `adres` (string, opsiyonel)
  - `pid` (integer, zorunlu)
  - `sure_ms` (integer, opsiyonel)
- outputSchema: var (alanlar: `adres`, `arac`, `komut`, `ok`, `once`, `pid`, `sonra`, `sonraki`, `sonraki_sembol`, `tid`, `vurdu`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_fs_diff`

Added, removed and changed files between two snapshots.

- Girdi alanları:
  - `once` (string, zorunlu) — Earlier snapshot: JSON, a file holding it, or an art_ id
  - `sonra` (string, zorunlu) — Later snapshot, same forms
- outputSchema: var (alanlar: `kayıt`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_fs_snapshot`

Snapshot a folder: size and mtime (optionally SHA-256) of every file, for reaplus_fs_diff and reaplus_timeline_merge.

- Girdi alanları:
  - `hash` (boolean, opsiyonel) — Also hash files up to 64 MiB
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `kayıt`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_fwimage_inspect`

Inspect firmware image headers offline (UBI EC/VID, DTBO, Image4 DER header-only).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `dosya`, `ok`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_game_archive_inspect`

Inspect game archives offline: Unreal Engine .pak footer, UnityFS/Addressables/SerializedFile, and Sony PSP PBP / PARAM.SFO.

- Girdi alanları:
  - `limit` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ghidra_analyze`

Ghidra headless import and analysis (with optional -processor language ID).

- Girdi alanları:
  - `path` (string, zorunlu)
  - `processor` (string, opsiyonel)
- outputSchema: var (alanlar: `arac`, `hedef`, `log`, `ok`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_apply_signature`

Apply a function prototype/name in the Ghidra project (kept for later calls when the project cache is on).

- Girdi alanları:
  - `addr` (string, zorunlu)
  - `path` (string, zorunlu)
  - `signature` (string, zorunlu)
- outputSchema: var (alanlar: `addr`, `arac`, `hedef`, `kalici`, `ok`, `sonuc`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_batch_decompile`

Batch-decompile up to 50 addresses in one call (bounded headless runs).

- Girdi alanları:
  - `addrs` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `hedef`, `ok`, `sonuclar`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ghidra_decompile`

Ghidra pseudo-code of the function at addr.

- Girdi alanları:
  - `addr` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `addr`, `arac`, `hedef`, `kod`, `ok`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_define_type`

Define a struct/typedef/function type in the Ghidra project from a JSON spec (kept when the project cache is on).

- Girdi alanları:
  - `path` (string, zorunlu)
  - `spec` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `hedef`, `ok`, `sonuc`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_disasm`

Ghidra disassembly at addr.

- Girdi alanları:
  - `addr` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `addr`, `arac`, `hedef`, `kod`, `ok`, `sayi`, `talimatlar`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_funcs`

List the functions of a binary with headless Ghidra.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `fonksiyonlar`, `hedef`, `ok`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_rename_comment`

Rename the function/label at an address and/or attach a comment in the cached Ghidra project; later decompile calls show it (needs the project cache).

- Girdi alanları:
  - `addr` (string, zorunlu)
  - `comment` (string, opsiyonel)
  - `name` (string, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `addr`, `arac`, `hedef`, `kalici`, `ok`, `sonuc`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_strings`

[HEAVY/EXTERNAL] Ghidra headless string list (prefer reaplus_file_strings for fast offline strings).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `hedef`, `ok`, `strings`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_trace`

Snapshot -> Ghidra Trace import.

- Girdi alanları:
  - `kayit` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `hedef`, `ok`, `sonuc`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_vt`

Function diff of two binaries: matched by name, then by address-independent body hash (stripped builds).

- Girdi alanları:
  - `eski` (string, zorunlu)
  - `yeni` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `degisen`, `eklenen`, `eski`, `ok`, `ozet`, `silinen`, `tasinan`, `yeni`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_xrefs`

Cross-references to addr, via headless Ghidra.

- Girdi alanları:
  - `addr` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `addr`, `arac`, `hedef`, `ok`, `xrefs`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_go_buildinfo`

Go build-id + module dependencies.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_go_funclines`

Go function, address and file:line map parsed from pclntab (filter, paging).

- Girdi alanları:
  - `filtre` (string, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_go_goresym`

GoReSym analysis, parsed JSON (honest error if missing).

- Girdi alanları:
  - `filtre` (string, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `path` (string, zorunlu)
  - `standart` (boolean, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_go_module`

go.mod summary: module, go version, require (indirect flag) and replace lists.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_go_version`

Go version from a binary (path) or from text.

- Girdi alanları:
  - `path` (string, opsiyonel)
  - `text` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_gpu_header_inspect`

Inspect GPU asset headers offline (DDS/KTX2/GLB declared fields only).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `dosya`, `ok`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_guided_workflows`

List guided workflow descriptors over registered rea tools (no execution).

- Girdi alanları:
  - `id` (string, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_hap_liste`

List the files inside a HarmonyOS HAP.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `dosya`, `dosyalar`, `ok`, `sayi`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_hap_manifest`

Bundle name and version from a HAP manifest.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `bundleName`, `dosya`, `kaynak`, `ok`, `version`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_har_endpoint_map`

Endpoint map from a HAR or pcap/pcapng: paths, parameter names, auth schemes. Values are never returned.

- Girdi alanları:
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_hook_yara_synth`

[FAST OFFLINE] Canonical ImpHash/RichHash/256-bit fuzzy similarity fingerprinter + self-verified YARA-X rule, Frida trace JS & x64dbg script synthesizer.

- Girdi alanları:
  - `compare_with` (string, opsiyonel)
  - `outputs` (enum[], opsiyonel)
  - `path` (string, zorunlu)
  - `rule_name` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_hopper_istek`

Write a Hopper request file (target plus addresses); Hopper itself is not run.

- Girdi alanları:
  - `adresler` (string[], opsiyonel)
  - `out` (string, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `adresler`, `arac`, `hedef`, `hopper`, `istekDosyasi`, `ok`)
- annotations: var (destructiveHint=true, readOnlyHint=false)

### `reaplus_hopper_tara`

Offline string/regex scan; returns match offsets with surrounding text.

- Girdi alanları:
  - `desen` (string, zorunlu)
  - `limit` (integer, opsiyonel)
  - `path` (string, zorunlu)
  - `regex` (boolean, opsiyonel)
- outputSchema: var (alanlar: `arac`, `desen`, `eslesmeler`, `hedef`, `ok`, `regex`, `sayi`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ida_flirt`

String-heuristic compiler/library guess; not a real FLIRT signature (apply signatures to the reaplus_ida_idb output in IDA for that).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `eslesmeler`, `guven`, `hedef`, `idaMevcut`, `kutuphane`, `method`, `not`, `ok`, `sayi`, `surumler`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ida_hexrays_caps`

Hex-Rays readiness: whether idat is present; probe=true runs idat on a temporary database and asks the decompiler plugin.

- Girdi alanları:
  - `probe` (boolean, opsiyonel)
- outputSchema: var (alanlar: `arac`, `decompiler`, `kurulu`, `neden`, `ok`, `protocol`, `yol`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ida_idb`

Create an IDA database for a binary in batch mode (needs idat).

- Girdi alanları:
  - `out` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `hedef`, `idat`, `idb`, `ok`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_il2cpp_dump`

Dump via Il2CppDumper (honest error if missing).

- Girdi alanları:
  - `binary_path` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `cikti`, `dosya`, `dosyaSayisi`, `log`, `ok`, `ozet`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_il2cpp_metadata`

IL2CPP global-metadata counts with per-call adjustable budgets.

- Girdi alanları:
  - `binary_path` (string, opsiyonel)
  - `max_file_bytes` (integer, opsiyonel)
  - `max_native_link_bytes` (integer, opsiyonel)
  - `max_structures` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `assemblySayisi`, `dosya`, `goruntuSayisi`, `metodSayisi`, `not`, `ok`, `ozet`, `sinifSayisi`, `surum`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_il2cpp_methods`

IL2CPP method names with declaring type (paged).

- Girdi alanları:
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `dosya`, `imzaSayisi`, `imzalar`, `metodSayisi`, `not`, `ok`, `sinirli`, `surum`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ilspy_decompile`

Decompile a .NET assembly to C# with ILSpy into out.

- Girdi alanları:
  - `out` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `ciktiDir`, `cs_sayisi`, `dosya`, `not`, `ok`, `uyari`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_investigate`

Automatic investigation plan (sniff + score + fallbacks).

- Girdi alanları:
  - `path` (string, zorunlu)
  - `soru` (string, opsiyonel)
- outputSchema: var (alanlar: `arac`, `intelligence`, `motor`, `motor_kurulu`, `ok`, `plan`, `skor`, `tip`, `yedekler`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ioc_export`

Extract indicators (IPs, domains, URLs, e-mails, hashes) from evidence files or text and export them as a STIX 2.1 bundle or CSV.

- Girdi alanları:
  - `format` (enum, opsiyonel)
  - `include_file_hashes` (boolean, opsiyonel) — Add the SHA-256 of each input file
  - `include_private` (boolean, opsiyonel) — Keep private and loopback addresses
  - `limit` (integer, opsiyonel)
  - `paths` (string[], opsiyonel)
  - `text` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ipa_inspect`

IPA offline: Info.plist, entitlements, provisioning profile, Mach-O encryption flag and frameworks.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jadx_class_view`

Bounded class view over existing jadx output (fields/methods pages).

- Girdi alanları:
  - `ciktiDir` (string, zorunlu)
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `sinif` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `dosya`, `ok`, `sinif`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jadx_classes`

APK class list (paged; optional name filter).

- Girdi alanları:
  - `apk_path` (string, zorunlu)
  - `filtre` (string, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
- outputSchema: var (alanlar: `arac`, `cache_hit`, `hatali_sinif`, `limit`, `next_offset`, `offset`, `ok`, `siniflar`, `toplam_sinif`, `truncated`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_jadx_decompile`

Decompile a single APK class.

- Girdi alanları:
  - `apk_path` (string, zorunlu)
  - `out` (string, zorunlu)
  - `sinif` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `bayt`, `ciktiDir`, `dosya`, `hatali_sinif`, `ok`, `sinif`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_jadx_full`

Decompile a whole APK with JADX into the out folder.

- Girdi alanları:
  - `apk_path` (string, zorunlu)
  - `out` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `ciktiDir`, `hatali_sinif`, `java_dosya_sayisi`, `ok`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_jadx_manifest`

[NEEDS JAVA/JADX] APK manifest summary (prefer reaplus_android_axml_inspect for instant zero-Java offline decoding).

- Girdi alanları:
  - `apk_path` (string, zorunlu)
- outputSchema: var (alanlar: `aktiviteler`, `apk`, `arac`, `hatali_sinif`, `izinler`, `ok`, `paket`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_jadx_method_view`

Bounded method body view over existing jadx output.

- Girdi alanları:
  - `ciktiDir` (string, zorunlu)
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `sinif` (string, zorunlu)
  - `yontem` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `dosya`, `ok`, `sinif`, `tool`, `yontem`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jadx_methods`

Method declarations in decompile output (paged; optional class filter).

- Girdi alanları:
  - `dir` (string, zorunlu)
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `sinif` (string, opsiyonel)
- outputSchema: var (alanlar: `arac`, `limit`, `methodlar`, `next_offset`, `offset`, `ok`, `toplam`, `truncated`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jadx_read`

Read a decompiled class by exact name (400-line pages).

- Girdi alanları:
  - `dir` (string, zorunlu)
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `sinif` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `dosya`, `next_offset`, `offset`, `ok`, `satirlar`, `toplam_satir`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jadx_xrefs`

Plain text search across decompile output (not a call graph; reaplus_dex_search gives call xrefs).

- Girdi alanları:
  - `dir` (string, zorunlu)
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `terim` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `kayitlar`, `limit`, `next_offset`, `offset`, `ok`, `toplam`, `truncated`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jeb_sorgu`

Call a JEB MCP endpoint (initialize handshake, then method with JSON params); plain HTTP POST if the endpoint does not speak MCP.

- Girdi alanları:
  - `govde` (string, opsiyonel)
  - `url` (string, zorunlu)
  - `yontem` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `durum`, `govde`, `ok`, `protokol`, `url`, `yontem`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_jeb_units`

List JEB units from a bridge script output file (bounded paging).

- Girdi alanları:
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_bundle`

Bundle module inventory: format, module ids, imports, exports, source map reference.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_deobfuscate`

[FAST OFFLINE] Pure-TS JS deobfuscator, Hermes HBC bytecode & RN .jsbundle extractor, Webpack chunks, VLQ SourceMap, Electron ASAR/IPC.

- Girdi alanları:
  - `path` (string, zorunlu)
  - `sourcemap_path` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_export_shape`

Functions, classes, ESM and CommonJS exports of a JS file.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_require`

Require/import graph (#imports/exports wildcards + imported_node_id filter).

- Girdi alanları:
  - `imported_node_id` (string, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_runtime_observe`

Statically observe JS tool registrations and fetch/XHR/axios/WebSocket endpoints (no execution).

- Girdi alanları:
  - `detail` (enum, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_source_bundle`

Compare source-map sources with bundle modules (added/removed/shared).

- Girdi alanları:
  - `bundle` (string, zorunlu)
  - `limit` (integer, opsiyonel)
  - `map` (string, zorunlu)
  - `offset` (integer, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_sourcemap`

Source-map summary; with line/column (1-based line, 0-based column) resolves the original position.

- Girdi alanları:
  - `column` (integer, opsiyonel)
  - `line` (integer, opsiyonel)
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_kb_annotate`

Persistent per-target (SHA-256) RE Knowledge Base: upsert, get, list, search, delete or clear (confirm: true) function renames, comments, C signatures, and tags across sessions.

- Girdi alanları:
  - `action` (enum, opsiyonel)
  - `address` (string, opsiyonel)
  - `comment` (string, opsiyonel)
  - `confidence` (number, opsiyonel)
  - `confirm` (boolean, opsiyonel) — Required for clear
  - `name` (string, opsiyonel)
  - `query` (string, opsiyonel)
  - `tag` (string, opsiyonel)
  - `tags` (string[], opsiyonel)
  - `target` (string, zorunlu)
  - `type_sig` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=true, readOnlyHint=false)

### `reaplus_kb_export`

Export a target's persistent RE Knowledge Base as a ready-to-import Ghidra Python, IDAPython, x64dbg (.dd64), Radare2, Markdown, or JSON script.

- Girdi alanları:
  - `format` (enum, zorunlu)
  - `image_base` (string, opsiyonel) — Hex image base to subtract for x64dbg module-relative addresses
  - `module_name` (string, opsiyonel)
  - `target` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_kuna_caps`

Probe a caller-installed Kuna binary (REA_KUNA_BIN or PATH).

- Girdi alanları: yok
- outputSchema: var (alanlar: `arac`, `kurulu`, `neden`, `ok`, `surum`, `yol`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_kuna_selection`

Kuna engine selection for a target (decision only; no analysis run).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `fallback_engine`, `hedef`, `hedef_turu`, `kurulu`, `neden`, `ok`, `secilen`, `yol`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_legacy_native_inspect`

Inspect legacy/installer Windows binaries offline: AutoIt, AutoHotkey, Delphi/C++Builder DFM (TPF0), Classic VB5/VB6, Nuitka, and Squirrel.Windows RELEASES.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_lldb_script`

Run LLDB commands against a program. They can EXECUTE THE TARGET. Give commands (inline text) or script (file). Needs lldb (REA_LLDB_PATH or PATH). REALDB test images are stepped by the built-in interpreter.

- Girdi alanları:
  - `commands` (string, opsiyonel) — LLDB commands, one per line
  - `path` (string, zorunlu)
  - `script` (string, opsiyonel) — Path of an LLDB command file
- outputSchema: var (alanlar: `arac`, `engine`, `ok`, `output`, `pc`, `stop_reason`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_macho_classdump`

class-dump output (honest error if missing).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_function_starts`

Decode LC_FUNCTION_STARTS ULEB128 addresses (thin or first FAT slice).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_info`

Mach-O header (architecture + file type).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_loads`

Mach-O load commands: segments and linked libraries.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_objc`

List Objective-C classes and categories of a Mach-O (read-only).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_otool`

otool output (honest error if missing).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_managed_compare`

Member differences between two managed (.NET) assemblies.

- Girdi alanları:
  - `a` (string, zorunlu)
  - `b` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `detay`, `ok`, `ozet`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_managed_import`

Normalize findings JSON ([{bulgu, uye}]) into a reconstruction record; pass json (text). Nothing is written.

- Girdi alanları:
  - `json` (string, opsiyonel)
  - `path` (string, opsiyonel)
- outputSchema: var (alanlar: `arac`, `detay`, `ok`, `ozet`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_managed_verify`

Check expected names (dependencies, types, methods) against a .NET assembly path or metadata JSON; beklenen is a JSON array.

- Girdi alanları:
  - `beklenen` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `detay`, `ok`, `ozet`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mem_dump_create`

Write a minidump of a live process to 'path' (full memory unless full:false). The file holds everything in the process memory. Needs onay: true (ask the user first). Refuses system processes and this server.

- Girdi alanları:
  - `full` (boolean, opsiyonel)
  - `onay` (boolean, zorunlu)
  - `overwrite` (boolean, opsiyonel)
  - `path` (string, zorunlu)
  - `pid` (integer, zorunlu)
- outputSchema: var (alanlar: `bytes`, `full`, `name`, `ok`, `path`, `pid`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_mem_dump_info`

Summarize a Windows minidump of any size via reaplus-mem: modules, thread and region counts, architecture.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arch`, `bytes`, `modules`, `ok`, `regions`, `threads`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mem_dump_scan`

Search the memory saved in a Windows minidump for a byte pattern with ?? wildcards, or a typed value (value + type).

- Girdi alanları:
  - `limit` (integer, opsiyonel)
  - `path` (string, zorunlu)
  - `pattern` (string, opsiyonel)
  - `type` (enum, opsiyonel)
  - `value` (number | string, opsiyonel)
- outputSchema: var (alanlar: `matches`, `ok`, `truncated`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mem_modules`

List the loaded modules of a live process (name, base, size, path) via reaplus-mem.

- Girdi alanları:
  - `pid` (integer, zorunlu)
- outputSchema: var (alanlar: `modules`, `ok`, `truncated`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_mem_pointers`

Find pointer chains leading to an address in a live process.

- Girdi alanları:
  - `address` (string, zorunlu)
  - `depth` (integer, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `max_offset` (integer, opsiyonel)
  - `pid` (integer, zorunlu)
- outputSchema: var (alanlar: `chains`, `ok`, `truncated`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_mem_read`

Read up to 64 KiB of a live process via reaplus-mem, as hex or (as: strings) as its ASCII/UTF-16 strings.

- Girdi alanları:
  - `address` (string, zorunlu)
  - `as` (enum, opsiyonel)
  - `length` (integer, zorunlu)
  - `min_len` (integer, opsiyonel)
  - `pid` (integer, zorunlu)
- outputSchema: var (alanlar: `address`, `hex`, `length`, `ok`, `strings`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_mem_regions`

List the committed memory regions of a live process (base, size, protection, type) via reaplus-mem.

- Girdi alanları:
  - `pid` (integer, zorunlu)
- outputSchema: var (alanlar: `ok`, `regions`, `truncated`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_mem_resolve`

Turn a restart-stable reference into an address: address, or module with offset or export name, then each entry of 'offsets' dereferences the pointer and adds it (the chain form reaplus_mem_pointers returns).

- Girdi alanları:
  - `address` (string, opsiyonel)
  - `export` (string, opsiyonel)
  - `module` (string, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `offsets` (integer[], opsiyonel)
  - `pid` (integer, zorunlu)
- outputSchema: var (alanlar: `address`, `module`, `ok`, `steps`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mem_scan`

Search a live process for a byte pattern with ?? wildcards, or a typed value (value + type; tolerance for f32/f64). 'protect' keeps regions with those r/w/x rights, 'module' searches one module, 'addresses' re-checks earlier hits.

- Girdi alanları:
  - `addresses` (string[], opsiyonel)
  - `limit` (integer, opsiyonel)
  - `module` (string, opsiyonel)
  - `pattern` (string, opsiyonel)
  - `pid` (integer, zorunlu)
  - `protect` (string, opsiyonel)
  - `tolerance` (number, opsiyonel)
  - `type` (enum, opsiyonel)
  - `value` (number | string, opsiyonel)
- outputSchema: var (alanlar: `matches`, `ok`, `scanned_bytes`, `skipped_bytes`, `truncated`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_mem_scan_diff`

Narrow a value hunt. Take values (addresses, or address + length), then pass the returned entries back as 'previous' with mode changed/unchanged/increased/decreased.

- Girdi alanları:
  - `address` (string, opsiyonel)
  - `addresses` (string[], opsiyonel)
  - `length` (integer, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `mode` (enum, opsiyonel)
  - `pid` (integer, zorunlu)
  - `previous` (object[], opsiyonel)
  - `tolerance` (number, opsiyonel)
  - `type` (enum, zorunlu)
- outputSchema: var (alanlar: `entries`, `mode`, `ok`, `truncated`, `type`, `unreadable`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mem_write`

WARNING: changes the memory of a live process, including code pages. Writes up to 4096 hex bytes and returns the old ones. Needs onay: true (ask the user first). Refuses system processes and this server.

- Girdi alanları:
  - `address` (string, zorunlu)
  - `hex` (string, zorunlu)
  - `onay` (boolean, zorunlu)
  - `pid` (integer, zorunlu)
- outputSchema: var (alanlar: `address`, `new`, `ok`, `old`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_minidump_inspect`

Inspect a Windows Minidump (.dmp MDMP) offline: streams, system info, modules, threads, crash exception code and faulting module+RVA.

- Girdi alanları:
  - `limit` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mips_funcs`

MIPS JAL target pre-scan, endianness from ELF (b64 or path).

- Girdi alanları:
  - `b64` (string, opsiyonel)
  - `path` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mips_psp_profile`

DOS INT 21h and MIPS JAL scan (b64 or path). An ELF32 MIPS header adds machine, entry, and flags read from the file. iskelet stays true because the JAL scan is not a function list.

- Girdi alanları:
  - `b64` (string, opsiyonel)
  - `path` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_missing_reason`

Why an engine is needed, how to install it on this platform, the fallback, and whether it is installed now.

- Girdi alanları:
  - `eksik` (string, zorunlu) — Engine name, e.g. jadx
  - `platform` (string, opsiyonel)
- outputSchema: var (alanlar: `alternatif`, `eksik`, `kur`, `kurulu`, `neden`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_model_inspect`

Inspect ML models (GGUF, Safetensors, PyTorch ZIP) and run a safe non-executing static Pickle opcode audit for RCE gadgets.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_net_capture`

Capture one localhost/data: request through mitmdump into a HAR file (out, default net.har).

- Girdi alanları:
  - `out` (string, opsiyonel)
  - `sure_sn` (integer, opsiyonel)
  - `url` (string, zorunlu)
- outputSchema: var (alanlar: `kayıt`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_obligation_advance`

Move one finding forward: `kod` links the code (state `kodlandı`); adding `test` links its test (state `testli`). Returns the new ledger; an unknown finding is an error.

- Girdi alanları:
  - `bulgu` (string, zorunlu) — Finding text exactly as in the ledger
  - `defter` (string, zorunlu) — Ledger JSON as returned by reaplus_obligation_ledger
  - `kod` (string, zorunlu) — Code reference, e.g. src/a.ts:31
  - `test` (string, opsiyonel) — Test reference, e.g. tests/a.test.mjs::name
- outputSchema: var (alanlar: `links`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_obligation_close`

Seal a ledger whose chain is complete; fails naming the open findings otherwise.

- Girdi alanları:
  - `text` (string, zorunlu) — Ledger JSON as returned by reaplus_obligation_ledger or _advance
- outputSchema: var (alanlar: `kapatıldı`, `links`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_obligation_ledger`

Start an obligation ledger: each finding must later get a code reference and a test (reaplus_obligation_advance). Duplicate findings are merged.

- Girdi alanları:
  - `bulgular` (string[], zorunlu)
  - `evidence_digest` (string, zorunlu)
  - `tools_sha256` (string, zorunlu)
- outputSchema: var (alanlar: `evidence_digest`, `kapatıldı`, `ledger_id`, `links`, `tools_sha256`)
- annotations: var (destructiveHint=false, idempotentHint=false, openWorldHint=false, readOnlyHint=true)

### `reaplus_obligation_summary`

Ledger state counts, coded and tested percentages and open findings.

- Girdi alanları:
  - `text` (string, zorunlu) — Ledger JSON as returned by reaplus_obligation_ledger or _advance
- outputSchema: var (alanlar: `acik_bulgular`, `coverage_percent`, `durumlar`, `kapatildi`, `total`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_obligation_verify`

List the findings whose chain is incomplete (no code, or testli without test).

- Girdi alanları:
  - `text` (string, zorunlu) — Ledger JSON as returned by reaplus_obligation_ledger or _advance
- outputSchema: var (alanlar: `eksik`, `ok`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_oci_inspect`

Inspect an OCI image layout offline: layout version, index manifests and blob digest verification. Does not pull.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `dosya`, `ok`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_packer_identify`

Identify 20+ PE/ELF packers, protectors and installers offline (UPX, Themida, VMProtect, Enigmavb, ASPack, MPRESS, NSIS, Inno, PyInstaller, AutoIt) with section entropy.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_patch_diff`

[FAST OFFLINE] Zero-Ghidra opcode-normalized N-day & security patch differ (relocation-invariant function matching, branch/bounds delta, hardening & string diff).

- Girdi alanları:
  - `max_candidates` (integer, opsiyonel)
  - `new_path` (string, zorunlu)
  - `old_path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `new_path`, `ok`, `old_path`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pcap_oku`

pcap/pcapng TCP reassembly per direction (retransmissions dropped, payload as text or hex). TLS is decrypted only with a keylog file and tshark (REA_TSHARK_PATH, PATH or the default Wireshark folder).

- Girdi alanları:
  - `keylog` (string, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `max_bytes` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pcap_packets`

Bounded classic-pcap packet inventory (producer limits explicit).

- Girdi alanları:
  - `limit` (integer, opsiyonel)
  - `max_captured_bytes_per_packet` (integer, opsiyonel)
  - `max_packets` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `path` (string, zorunlu)
  - `total_scan_cap` (integer, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pcap_streams_ja3`

[FAST OFFLINE] Pure-TS PCAP/PCAPNG TCP stream reassembly (HTTP/WebSocket/Protobuf preview), TLS ClientHello SNI/ALPN + MD5 JA3 fingerprinting, and DNS DGA/tunnel detection.

- Girdi alanları:
  - `max_packets` (integer, opsiyonel)
  - `max_streams` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pdb_indir`

Download a PDB from the Microsoft symbol server using the CodeView RSDS record in the PE debug directory + integrity + cache.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `cache`, `dosya`, `guid`, `ok`, `pdb`, `url`, `yas`, `yol`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_pdb_symbols`

Read symbols from a PDB (path = PDB or its PE): list/filter, or resolve an RVA to name+offset. Finds the PDB next to the PE or in the reaplus_pdb_indir cache.

- Girdi alanları:
  - `address` (string, opsiyonel)
  - `filter` (string, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `path` (string, zorunlu)
  - `pdb_path` (string, opsiyonel)
- outputSchema: var (alanlar: `arac`, `dosya`, `ok`, `pdb`, `pe_eslesmesi_dogrulandi`, `sembol_sayisi`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pdb_yolu`

PDB path and GUID from the PE debug directory.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `dosya`, `guid`, `ok`, `pdb`, `yas`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_deep`

Deep PE inspection: Authenticode/PKCS#7 signer names, Load Config (CFG/SafeSEH/Cookie), and Resource/VersionInfo/Manifest.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_exports`

PE export table: names, ordinals, RVAs and forwarders (paged, name filter).

- Girdi alanları:
  - `filter` (string, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `dll`, `dosya`, `exports`, `offset`, `ok`, `sayi`, `toplam`, `truncated`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_functions`

PE function boundaries from .pdata plus export/PDB/entry names (no external tool).

- Girdi alanları:
  - `filter` (string, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `path` (string, zorunlu)
  - `pdb_path` (string, opsiyonel)
- outputSchema: var (alanlar: `arac`, `dosya`, `fonksiyonlar`, `offset`, `ok`, `pdb`, `sayi`, `toplam`, `truncated`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_imports`

PE imports incl. delay-load; all DLL names, functions paged (default 200).

- Girdi alanları:
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `dlls`, `dosya`, `fonksiyonlar`, `gecikmeli_dlls`, `not`, `offset`, `ok`, `sayi`, `toplam`, `truncated`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_info`

PE header information.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `bit`, `dosya`, `entry`, `entry_hex`, `machine`, `machine_hex`, `ok`, `section_sayisi`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_overlay`

PE overlay size, certificate table and load-config summary (offline, bounded).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `details`, `dosya`, `ok`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_resources_extract`

List PE resources (type/name/lang/size/sha256) and, with out, extract them (icons as .ico).

- Girdi alanları:
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `out` (string, opsiyonel)
  - `path` (string, zorunlu)
  - `type` (string, opsiyonel)
- outputSchema: var (alanlar: `arac`, `dosya`, `kaynaklar`, `offset`, `ok`, `sayi`, `toplam`, `truncated`, `yazilan`)
- annotations: var (destructiveHint=true, readOnlyHint=false)

### `reaplus_pe_sections`

PE section table: virtual/raw layout, flags, entropy.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `bolumler`, `dosya`, `ok`, `sayi`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pkg_inspect`

Inspect a macOS flat .pkg (xar) offline: header and bounded TOC member list. Does not extract or install.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `dosya`, `ok`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_prefetch_lnk_inspect`

Parse a Windows Prefetch file (also MAM-compressed), a .lnk shortcut or a Jump List: what ran, how often, when, and which files or targets it points at.

- Girdi alanları:
  - `limit` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pro_bridges_caps`

Probe optional pro RE bridges (FLARE FLOSS, Unicorn, Binary Ninja MCP, Ghidra FindTypeRefs) and optionally run bounded FLOSS string decoding.

- Girdi alanları:
  - `mode` (enum, opsiyonel)
  - `path` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_process_caps`

Check what process observation this host supports.

- Girdi alanları: yok
- outputSchema: var (alanlar: `details`, `kayıt`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_process_compare`

Run a program twice, with pipes and under a Windows pseudo console (ConPTY), and compare exit code and text.

- Girdi alanları:
  - `args` (string[], opsiyonel)
  - `cmd` (string, zorunlu)
  - `timeout_ms` (integer, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_process_list`

List running processes (pid, parent, name, path, bitness) via reaplus-mem; 'name' filters by substring.

- Girdi alanları:
  - `limit` (integer, opsiyonel)
  - `name` (string, opsiyonel)
- outputSchema: var (alanlar: `ok`, `processes`, `total`, `truncated`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_process_run`

Run one program (no shell) and record exit code, duration, stdout and stderr (32 KiB each). cmd is the program; args its arguments.

- Girdi alanları:
  - `args` (string[], opsiyonel)
  - `cmd` (string, zorunlu)
  - `timeout_ms` (integer, opsiyonel)
- outputSchema: var (alanlar: `kayıt`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_project_cache`

Inspect, prune, or clear persistent SHA-256 Ghidra and JADX analysis project caches (enables 10-30x faster repeated queries).

- Girdi alanları:
  - `action` (enum, opsiyonel)
  - `kind` (enum, opsiyonel)
  - `max_entries` (integer, opsiyonel)
  - `sha256` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=true, readOnlyHint=false)

### `reaplus_protobuf_wire_decode`

[FAST OFFLINE] Schemaless Protobuf wire-format recursive decoder (hex, base64, gRPC frame, or file+offset) with inferred proto3 schema skeleton.

- Girdi alanları:
  - `encoding` (enum, opsiyonel)
  - `input` (string, zorunlu)
  - `length` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_protocol_infer`

[FAST OFFLINE] Multi-sample unknown binary protocol/TLV/CRC32/length/sequence auto-inferencer generating Kaitai Struct (.ksy) & Wireshark Lua dissectors.

- Girdi alanları:
  - `encoding` (enum, opsiyonel)
  - `pcap_path` (string, opsiyonel)
  - `protocol_name` (string, opsiyonel)
  - `samples` (string[], opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pwn_elf_layout`

ELF sections, segments and exploit mitigations.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pwn_gadgets`

ret-terminated gadgets from disassembly text, or from an x86/x64 ELF/PE (path).

- Girdi alanları:
  - `path` (string, opsiyonel)
  - `text` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pyc_inspect`

Inspect a CPython .pyc header offline: magic, flags, timestamp or hash fields.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `dosya`, `ok`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pyinstaller_extract`

List a PyInstaller executable's CArchive/PYZ entries and, with out, extract them as files and .pyc (inspect with reaplus_pyc_inspect). Python is not run.

- Girdi alanları:
  - `filter` (string, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `out` (string, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `dosya`, `girdiler`, `offset`, `ok`, `python`, `sayi`, `toplam`, `truncated`, `uyarilar`, `yazilan`)
- annotations: var (destructiveHint=true, readOnlyHint=false)

### `reaplus_r2_callgraph`

Function call graph of a binary, via radare2.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `fonksiyonlar`, `hedef`, `kenar_sayisi`, `ok`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_r2_debug`

One-shot batch debug: run a Windows PE under cdb, break at addr (static VA, runtime address or module!name), return registers, stack and code. ok:false if the breakpoint is not reached.

- Girdi alanları:
  - `addr` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `bpAddr`, `cikti`, `hedef`, `motor`, `not`, `ok`, `reached`, `registers`, `runtime_address`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_r2_esil`

Emulate from addr with radare2 ESIL and return the registers.

- Girdi alanları:
  - `addr` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `addr`, `adim`, `arac`, `hedef`, `ok`, `regs`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_raw_bytes_inspect`

Bounded file-offset hex+ASCII dump, window entropy, and hex wildcard or ASCII pattern search.

- Girdi alanları:
  - `ascii_pattern` (string, opsiyonel)
  - `hex_pattern` (string, opsiyonel)
  - `length` (integer, opsiyonel)
  - `max_matches` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_readiness`

Reconstruction readiness score from counts, an evidence bundle or an obligation ledger.

- Girdi alanları:
  - `text` (string, zorunlu) — JSON: {fonksiyonlar, problemler, bilinmeyenler} counts, or a reaplus_evidence_bundle / reaplus_obligation_ledger result
- outputSchema: var (alanlar: `arac`, `eksik`, `ok`, `seviye`, `skor`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_recon_funcs`

Function list from decompiler pseudo-code (C signatures, sub_X, function X).

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_recon_harness`

C harness draft from pseudo-code: type aliases, stubs, definitions and a main calling each function.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_recon_tag`

Case tag record (case id, note, pseudo-code hash and function names); returned, not stored.

- Girdi alanları:
  - `case_id` (string, opsiyonel)
  - `note` (string, opsiyonel)
  - `text` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_registry_hive_inspect`

Read an offline Windows registry hive (SOFTWARE, SYSTEM, NTUSER.DAT): Run keys, services and UserAssist, or the subkeys and values of one key.

- Girdi alanları:
  - `key` (string, opsiyonel) — Key below the hive root, e.g. ControlSet001\Services; omit for the artifact summary
  - `limit` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_registry_izi`

Registry writes and deletions, extracted from recorded API events.

- Girdi alanları:
  - `text` (string, zorunlu) — JSON array of {api, args?, path?, key?}
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_release_exposure`

Scan a file/dir inventory for exposure facts (credential names, home paths, signing fields; values never returned).

- Girdi alanları:
  - `limit` (integer, opsiyonel)
  - `max_bytes_per_file` (integer, opsiyonel)
  - `max_files` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `path` (string, opsiyonel)
  - `text` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_rom_inspect`

Inspect console ROM headers offline (iNES/Genesis/GBA declared fields only).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `dosya`, `ok`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_route_intent`

[START HERE / ROUTER] Route a natural-language goal (EN or TR) plus optional file path to the top 1-5 ReaPlus tools with pre-filled arguments and disambiguation notes.

- Girdi alanları:
  - `limit` (integer, opsiyonel)
  - `path` (string, opsiyonel)
  - `question` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_scan_repo`

Scan a folder or file: type of each file and the tool to open it with.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_scan_repo_paralel`

Same scan as reaplus_scan_repo with adjustable parallelism and an error list.

- Girdi alanları:
  - `eszamanlilik` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `iptalEdildi`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_session_snapshot`

Bounded snapshot of a conduit session event buffer (in-process only).

- Girdi alanları:
  - `after` (integer, opsiyonel)
  - `limit` (integer, opsiyonel)
  - `session_id` (string, zorunlu)
  - `tail` (boolean, opsiyonel)
- outputSchema: var (alanlar: `arac`, `createdAt`, `engine`, `event`, `ok`, `session_id`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_sigma_scan`

Match Sigma rules against an EVTX file, auditd log or JSON events. Rules that use unsupported features are listed, never counted as no match.

- Girdi alanları:
  - `limit` (integer, opsiyonel)
  - `path` (string, zorunlu) — EVTX, auditd log or JSON/JSONL events
  - `rules` (string, opsiyonel) — Sigma YAML text (or give rules_path)
  - `rules_path` (string, opsiyonel) — A .yml rule file or a folder of them
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_sniff`

Identify a file type by magic bytes and suggest an engine. Give path or base64 bytes.

- Girdi alanları:
  - `b64dosya` (string, opsiyonel) — First bytes, base64
  - `path` (string, opsiyonel)
- outputSchema: var (alanlar: `makine`, `motor`, `tip`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_sqlite_query`

Run a strictly read-only SQLite query (SELECT/WITH/PRAGMA/EXPLAIN) with row and byte budgets.

- Girdi alanları:
  - `limit` (integer, opsiyonel)
  - `path` (string, zorunlu)
  - `sql` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_sqlite_snapshot`

Read the SQLite header, tables, full schema (columns/indexes/views/triggers via node:sqlite), and row counts read-only.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `details`, `dosya`, `ok`, `sayfaBoyutu`, `tablolar`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_storage_dump`

Cookies and localStorage of a page. Values are masked unless mask is false.

- Girdi alanları:
  - `mask` (boolean, opsiyonel)
  - `url` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_string_deobfuscate`

[FAST OFFLINE] Reconstruct x86/x64 stack-strings, run 1-byte XOR sweep / multi-byte XOR key decode, Caesar shift probe, and embedded Base64 decoding.

- Girdi alanları:
  - `max_results` (integer, opsiyonel)
  - `min_len` (integer, opsiyonel)
  - `path` (string, zorunlu)
  - `xor_key` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_timeline_merge`

Merge EVTX, auditd, pcap, filesystem snapshot (reaplus_fs_snapshot JSON) and crash/event JSON files into one time-ordered timeline.

- Girdi alanları:
  - `contains` (string, opsiyonel) — Keep events containing this text
  - `from` (string, opsiyonel) — ISO-8601 lower bound
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `paths` (string[], zorunlu)
  - `to` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_toolchain_identify`

Identify 16+ native/managed toolchains (Rust+cargo-auditable+UniFFI, Go, Nim, Zig, GHC, OCaml, D, Fortran, MSVC/GCC/Clang, Swift, .NET, Flutter, Electron, PyInstaller, UPX).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ttd_info`

Read a Windows time-travel trace (.run) or crash dump with cdb: modules; for traces also the lifetime, events and optionally the calls of one function. TTD queries need the cdb that ships with WinDbg (REA_CDB_PATH). REATD test files are parsed directly.

- Girdi alanları:
  - `calls` (string, opsiyonel) — module!function whose calls to list (.run only)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `engine`, `module_count`, `modules`, `ok`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_typedef_oner`

Suggest argument names for recorded API calls and propagate them across registers.

- Girdi alanları:
  - `text` (string, zorunlu) — JSON {cagrilar: [{api, args: [{reg}]}]}
- outputSchema: var (alanlar: `arac`, `ok`, `oneriler`, `sayi`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_uefi_extract`

Extract one FFS file (by UI name or GUID) to a new path: PE32/TE/raw section body by default, section=all for the whole file body. Never overwrites.

- Girdi alanları:
  - `name` (string, opsiyonel)
  - `out` (string, zorunlu)
  - `path` (string, zorunlu)
  - `section` (enum, opsiyonel)
- outputSchema: var (alanlar: `details`, `dosya`, `ok`, `tool`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_uefi_inspect`

UEFI image: firmware volumes (incl. LZMA/Brotli-nested), FFS files with standard GUIDs, UI names and sections. Does not flash or execute.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `dosya`, `ok`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_uefi_nvram_inspect`

EDK2 variable store (NVRAM/OVMF_VARS): names, vendor GUIDs, sizes, attributes and state. Does not write variables.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `dosya`, `ok`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_unpack_hunt`

Guided flow for an unknown packer.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `adimlar`, `arac`, `karar`, `ok`, `paketleyiciler`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_unpack_try`

Detect the packer of a file and try the matching unpacker.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `sonuc`, `yontem`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_upx_info`

[EXTERNAL] Check UPX compression via upx CLI (prefer reaplus_packer_identify for 20+ packers offline).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `cikti`, `dosya`, `not`, `ok`, `sikisik`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_upx_unpack`

Unpack a UPX-packed file into out.

- Girdi alanları:
  - `out` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `cikti`, `dosya`, `log`, `ok`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_v8cache_inspect`

Read the header of a V8 code cache (bytenode .jsc, cachedData): magic, version hash, source length, flag hash and whether it was built by the same V8 as this server. Never executes it.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `dosya`, `ok`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_vsix_inspect`

Inspect a VSIX package offline: extension.vsixmanifest identity, targets, assets and native members. Does not install.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `dosya`, `ok`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_wasm_decode`

WASM (wabt wasm2wat) or WAT text, paged by lines; writes nothing.

- Girdi alanları:
  - `limit` (integer, opsiyonel)
  - `offset` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_wasm_exports`

Export list from WAT text or a .wat/.wasm file (offline).

- Girdi alanları:
  - `path` (string, opsiyonel)
  - `wat` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_wasm_imports`

WASM import list (b64 or path).

- Girdi alanları:
  - `b64` (string, opsiyonel)
  - `path` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_wasm_sections`

WASM section table (b64 or path).

- Girdi alanları:
  - `b64` (string, opsiyonel)
  - `path` (string, opsiyonel)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_wasm_validate`

Validate a .wasm module with wasm-validate (WABT).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `detay`, `ok`, `ozet`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_web3_deep_inspect`

Deep Web3 offline analysis: Solana sBPF ELF (syscalls, Anchor, Base58 IDs) and EVM bytecode (EIP-1167 proxy, ERC-1967 storage slots, Solidity CBOR metadata, PUSH4 selectors).

- Girdi alanları:
  - `input` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_wheel_inspect`

Inspect Python wheels (.whl METADATA/WHEEL + cryptographic RECORD SHA-256 verification) and PyInstaller CArchive binaries.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_yara_scan`

Scan a file with native YARA-X (yr)/YARA or the built-in YARA-lite engine (text/hex/regex strings, nocase/wide/fullword, filesize, uintXX, counts, offsets, N of; unsupported syntax is an error, never a silent miss).

- Girdi alanları:
  - `path` (string, zorunlu)
  - `rules` (string, zorunlu)
- outputSchema: var (alanlar: `details`, `ok`, `summary`, `tool`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `session_close`

Drop an application session and its event buffer.

- Girdi alanları:
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: `closed`, `session_id`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `session_list`

List application sessions held in this process.

- Girdi alanları: yok
- outputSchema: var (alanlar: `sessions`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `session_open`

Open an application session for an engine. Returns session_id for later tool arguments.

- Girdi alanları:
  - `engine` (enum, zorunlu)
- outputSchema: var (alanlar: `createdAt`, `engine`, `session_id`)
- annotations: var (destructiveHint=false, idempotentHint=false, openWorldHint=false, readOnlyHint=false)

### `static_info`

Report radare2 static-engine capabilities, r2 availability, and the open target (if any).

- Girdi alanları:
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: `capabilities`, `engine`, `r2`, `session_id`, `target`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `strings`

Strings found in the binary (address, section, length, text).

- Girdi alanları:
  - `limit` (integer, opsiyonel) — Max strings returned (default 200).
  - `min_length` (integer, opsiyonel) — Keep strings with length >= this (default 0).
  - `offset` (integer, opsiyonel) — Skip this many matches (default 0).
  - `section` (string, opsiyonel) — Only strings from this section, e.g. ".rodata".
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: `offset`, `session_id`, `strings`, `total`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `xrefs`

Cross-references to and/or from an address (code and data).

- Girdi alanları:
  - `address` (string | number, zorunlu) — Target address as hex ("0x400200"), decimal, or flag name ("entry0").
  - `direction` (enum, opsiyonel)
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: `address`, `from`, `session_id`, `to`)
- annotations: var (openWorldHint=true, readOnlyHint=false)

## Resources

- `rea-plus://capabilities-safety` — ad: `capabilities-safety` — mimeType: `application/json` — Statik yetenek ve guvenlik kurallari ozeti (salt-okunur).
- `rea-plus://server-info` — ad: `server-info` — mimeType: `application/json` — Statik sunucu kimligi ve yuzey ozeti (salt-okunur).

## Prompts

- `android-triage` — argümanlar: `focus` (opsiyonel), `path` (zorunlu) — jadx-based static triage flow for an APK (side-effect-free prompt).
- `binary-diff` — argümanlar: `eski` (zorunlu), `focus` (opsiyonel), `yeni` (zorunlu) — Function diff and patch-review flow between two versions (side-effect-free prompt).
- `dotnet-malware-triage` — argümanlar: `focus` (opsiyonel), `path` (zorunlu) — Static malware-triage flow for a .NET sample (side-effect-free prompt).
- `elf-linux-triage` — argümanlar: `focus` (opsiyonel), `path` (zorunlu) — Static layout -> symbol -> gadget triage flow for an ELF target (side-effect-free prompt).
- `evidence-report` — argümanlar: `focus` (opsiyonel), `path` (zorunlu) — Flow that turns an evidence bundle into a verified report (side-effect-free prompt).
- `packer-triage` — argümanlar: `focus` (opsiyonel), `path` (zorunlu) — Sequential, static-first rea flow for packer/protection detection (side-effect-free prompt).
- `pe-crash-triage` — argümanlar: `focus` (opsiyonel), `path` (zorunlu) — Triage -> static -> crash -> behavior flow for a PE target (side-effect-free prompt).

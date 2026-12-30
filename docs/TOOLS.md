# ReaPlus Tool Reference

> This file is auto-generated; do not edit by hand. Source: the real MCP
> surface of the compiled server (`dist/server.js`). To regenerate:
> `npm run build && node scripts/generate-tool-reference.mjs`

## Summary

- Server: `rea-plus` 0.26.0
- Total tools: 296
- Total resources: 2
- Total prompts: 7
- Tools with outputSchema: 293
- Tools with annotations: 296

## Tools

### `close_target`

Release the binary target (and its radare2 process) held by a session.

- Input fields:
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
- outputSchema: present (fields: `closed`, `session_id`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_attach`

Attach by pid, or, on a frida session, connect to a listening Frida Gadget (gadget host:port) or a running mobile package on USB (usb + package). The target keeps running after debug_close.

- Input fields:
  - `auto_analyze` (boolean, optional) — Run x64dbg auto-analysis after attaching (slower).
  - `break_on_entry` (boolean, optional) — Pause the debuggee right after attaching.
  - `gadget` (string, optional) — Frida Gadget listen address host:port. For targets that cannot be attached by pid.
  - `package` (string, optional) — Process or mobile package name. Defaults to Gadget. Required with usb.
  - `pid` (integer, optional) — Live process id. Required unless gadget or usb is set.
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
  - `usb` (boolean, optional) — Use the USB Frida device (phone or tablet) instead of a host:port Gadget.
- outputSchema: present (fields: `architecture`, `attached`, `engine`, `entry_point`, `mode`, `module_base`, `module_entry`, `path`, `pid`, `session_id`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_breakpoint`

Set, remove, or list breakpoints. Address may be hex, a number, or an x64dbg expression.

- Input fields:
  - `action` (enum, optional)
  - `address` (string | number, optional) — Required for set/remove; ignored for list.
  - `condition` (string, optional) — Break condition expression (set only).
  - `log_text` (string, optional) — Log text on hit (set only).
  - `name` (string, optional) — Breakpoint name (set only).
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
  - `type` (enum, optional)
- outputSchema: present
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_callstack`

Read the current thread's call stack (address, module, function per frame).

- Input fields:
  - `max_frames` (integer, optional) — Max frames returned (default 50).
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
- outputSchema: present (fields: `frames`, `session_id`, `threadId`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `debug_close`

Tear down the hidden x64dbg process held by a session. Launched targets are stopped; attached targets are detached and left running.

- Input fields:
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
- outputSchema: present (fields: `closed`, `session_id`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_code`

Live code: disassemble at an address (default: the stopped instruction pointer), assemble one instruction, or run until an address. Requires confirm:true.

- Input fields:
  - `action` (enum, required)
  - `address` (string | number, optional) — Address as hex ("0x140001000"), decimal, or an engine expression ("cip").
  - `confirm` (boolean, optional) — Must be true or the tool returns confirmation_required and does not touch the debuggee.
  - `count` (integer, optional) — Instruction count for disassemble (default 12).
  - `instruction` (string, optional) — Single instruction for assemble.
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
- outputSchema: present
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_continue`

Resume the debuggee until the next breakpoint, single-step, or exit. The stop posts an event (debug.breakpoint_hit / debug.exited / debug.paused) retrievable via events_pull.

- Input fields:
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
- outputSchema: present (fields: `address`, `reason`, `session_id`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_memory`

Live process memory: read, search, or dump. Requires confirm:true. Without it the call returns confirmation_required and does not touch the debuggee.

- Input fields:
  - `action` (enum, required)
  - `address` (string | number, optional) — Read/dump address.
  - `confirm` (boolean, optional) — Must be true or the tool returns confirmation_required and does not touch the debuggee.
  - `length` (integer, optional) — Search length in bytes (default 4096, or the main module).
  - `max_results` (integer, optional)
  - `pattern` (string, optional) — Search pattern. Hex bytes, or ascii when search_type is ascii.
  - `search_type` (enum, optional)
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
  - `size` (integer, optional) — Byte count for read (default 64) or dump (default 256).
  - `start_address` (string | number, optional) — Address as hex ("0x140001000"), decimal, or an engine expression ("cip").
- outputSchema: present
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `debug_open`

Open a PE target for live debugging on this session's debug engine. Auto-detects x86/x64 and leaves the debuggee paused. x64dbg breaks on entry; cdb stops at the initial loader breakpoint and reports the PE entry.

- Input fields:
  - `auto_analyze` (boolean, optional) — Run x64dbg auto-analysis after loading (slower).
  - `break_on_entry` (boolean, optional) — Stop at the entry point after loading.
  - `command_line_args` (string, optional) — Command line arguments for the debuggee.
  - `path` (string, required) — Filesystem path of the PE binary to debug.
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
- outputSchema: present (fields: `architecture`, `attached`, `engine`, `entry_point`, `mode`, `module_base`, `module_entry`, `opened`, `path`, `pid`, `session_id`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_pause`

Asynchronously break a running debuggee. Idempotent when already paused.

- Input fields:
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
- outputSchema: present (fields: `address`, `reason`, `session_id`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_plugin`

x64dbg Scylla and ScyllaHide. status reports files on disk. dump and hide do not open a window: a missing headless plugin returns engine_unavailable with the plugins path. Requires confirm:true. cdb and frida return capability_unsupported.

- Input fields:
  - `action` (enum, required)
  - `confirm` (boolean, optional) — Must be true or the tool returns confirmation_required and does not touch the debuggee.
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
- outputSchema: present
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `debug_registers`

Read debuggee registers (general + flags; segment/debug optionally).

- Input fields:
  - `include_debug` (boolean, optional) — Include debug registers.
  - `include_segment` (boolean, optional) — Include segment registers.
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
- outputSchema: present (fields: `debug`, `flags`, `general`, `segment`, `session_id`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `debug_state`

Report live debug state (running/paused/terminated + pause reason) and the open target, if any.

- Input fields:
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
- outputSchema: present
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `debug_step`

Single-step the debuggee (into or over calls) and report the new location.

- Input fields:
  - `count` (integer, optional) — Steps to take (default 1).
  - `kind` (enum, optional)
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
- outputSchema: present (fields: `address`, `disassembly`, `function`, `kind`, `module`, `registers`, `session_id`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_thread`

Live threads: list, select, freeze, thaw, or read one thread's context. The id is the value returned by list (cdb index, x64dbg/frida OS thread id). Requires confirm:true. Frida has no suspend or switch API.

- Input fields:
  - `action` (enum, required)
  - `confirm` (boolean, optional) — Must be true or the tool returns confirmation_required and does not touch the debuggee.
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
  - `thread_id` (integer, optional)
- outputSchema: present
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_time`

Checkpoint snapshot, the checkpoint timeline, and rewind of one checkpoint. A checkpoint is the active thread's registers, the thread list, and one memory window. Requires confirm:true.

- Input fields:
  - `action` (enum, required)
  - `checkpoint_id` (string, optional)
  - `confirm` (boolean, optional) — Must be true or the tool returns confirmation_required and does not touch the debuggee.
  - `memory_size` (integer, optional) — Bytes captured at the instruction pointer (default 64).
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
- outputSchema: present
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `disassemble`

Disassemble instructions at an address (linear, `count` ops) or a whole function. Defaults to the entry function.

- Input fields:
  - `address` (string | number, optional) — Target address as hex ("0x400200"), decimal, or flag name ("entry0").
  - `count` (integer, optional) — Ops for address mode (default 32).
  - `function` (string, optional) — Function name or address, e.g. "entry0".
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
- outputSchema: present (fields: `count`, `location`, `ops`, `session_id`, `text`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `dump`

Read raw bytes at an address as hexdump text or a JSON byte array.

- Input fields:
  - `address` (string | number, required) — Target address as hex ("0x400200"), decimal, or flag name ("entry0").
  - `format` (enum, optional)
  - `length` (integer, optional) — Bytes to read (default 128).
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
- outputSchema: present (fields: `address`, `bytes`, `format`, `length`, `session_id`, `text`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `events_pull`

Pull events stored for one application session since a sequence number. This does not subscribe to push notifications.

- Input fields:
  - `after` (integer, optional) — Return events with seq greater than this.
  - `limit` (integer, optional)
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
- outputSchema: present (fields: `events`, `retainedFrom`, `session_id`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `explain`

Short Turkish explanation of an assembly window: what the region does, where it jumps, and which calls notify the user or the system. Pass instructions already disassembled, or a session_id. A live debug session is read only when confirm is true. Call this when the user asks what the assembly means.

- Input fields:
  - `address` (string | number, optional) — Address to disassemble when instructions are omitted.
  - `confirm` (boolean, optional) — Required only when explain itself disassembles a live debug session. Pasted instructions skip this.
  - `count` (integer, optional) — How many instructions to read (default 16).
  - `instructions` (object[], optional) — Already fetched ops. When set, the debugger is not called.
  - `session_id` (string, optional) — Application session id. Not an MCP protocol session.
- outputSchema: present (fields: `atlamalar`, `bildirimler`, `cagrilar`, `dil`, `gosterilen`, `kaynak`, `komut_sayisi`, `ozet`, `satirlar`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `get_cfg`

Control-flow graph of a function as JSON and/or Graphviz DOT. Defaults to the entry function.

- Input fields:
  - `address` (string | number, optional) — Target address as hex ("0x400200"), decimal, or flag name ("entry0").
  - `format` (enum, optional)
  - `function` (string, optional) — Function name or address, e.g. "entry0".
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
- outputSchema: present (fields: `dot`, `function`, `json`, `location`, `session_id`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `health`

Report bridge liveness. Does not touch a debugger engine.

- Input fields: none
- outputSchema: present (fields: `name`, `protocol`, `sessions`, `status`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `open_target`

Open a binary target for static analysis in a radare2 session. Only mode 'static' is supported; anything else is a capability error. Requires r2 on PATH.

- Input fields:
  - `mode` (string, optional) — Analysis mode. Only "static" is supported.
  - `path` (string, required) — Filesystem path of the binary to analyze.
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
- outputSchema: present (fields: `engine`, `mode`, `opened`, `path`, `session_id`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `prerequisites`

Check the programs Conduit uses (radare2, x64dbg, cdb, Python, Frida, Graphviz, ScyllaHide). Missing ones include a download URL and where to put the files. The bridge does not download them. Call this when a tool is missing or before choosing an engine.

- Input fields: none
- outputSchema: present (fields: `araclar`, `ozet`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=true, readOnlyHint=true)

### `reaplus_adb_devices`

List of connected devices (bounded paging).

- Input fields:
  - `limit` (integer, optional)
  - `offset` (integer, optional)
- outputSchema: present (fields: `arac`, `cihazTurleri`, `cihazlar`, `limit`, `offset`, `ok`, `toplam`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_install`

APK cihaza kurulum.

- Input fields:
  - `apk_path` (string, required)
  - `seri` (string, optional)
- outputSchema: present (fields: `apk`, `arac`, `ok`, `sonuc`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_logcat`

Device logcat dump (bounded window).

- Input fields:
  - `offset` (integer, optional)
  - `satir` (integer, optional)
  - `seri` (string, optional)
- outputSchema: present (fields: `arac`, `offset`, `ok`, `satirlar`, `toplam_satir`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_ls`

List a remote directory via adb shell ls (bounded paging).

- Input fields:
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, required)
  - `seri` (string, optional)
- outputSchema: present (fields: `arac`, `girdiler`, `limit`, `offset`, `ok`, `toplam`, `yol`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_packages`

List of installed packages (scope + bounded paging).

- Input fields:
  - `filtre` (string, optional)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `scope` (enum, optional)
  - `seri` (string, optional)
- outputSchema: present (fields: `arac`, `limit`, `offset`, `ok`, `paketler`, `scope`, `toplam`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_pull`

Run adb pull into a local file (REA_ADB_BIN or adb on PATH).

- Input fields:
  - `out` (string, required)
  - `remote` (string, required)
  - `seri` (string, optional)
- outputSchema: present (fields: `arac`, `bayt`, `cikis`, `ok`, `uzak`, `yerel`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_screencap`

Device screenshot.

- Input fields:
  - `out` (string, required)
  - `seri` (string, optional)
- outputSchema: present (fields: `arac`, `bayt`, `ok`, `yol`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_afl_fuzz`

Fuzz a program with AFL++. EXECUTES THE TARGET. Accepts a C/C++ source file (compiled with afl-cc) or a Linux ELF (QEMU mode); uses local afl-fuzz or the aflplusplus/aflplusplus Docker image. REAFZ test targets run in the built-in mutator.

- Input fields:
  - `path` (string, required)
  - `seconds` (integer, optional)
  - `seeds` (string, optional)
- outputSchema: present (fields: `arac`, `crashes`, `engine`, `execs_done`, `hangs`, `ok`, `paths_found`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_analysis_settings`

Effective analysis settings from the real env parsers (per-section errors, no silent defaults).

- Input fields: none
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_analysis_settings_validate`

Validate proposed setting changes with the real parsers (never mutates process.env).

- Input fields:
  - `changes` (object, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_axml_inspect`

[FAST OFFLINE, NO JAVA] Pure-TS Android Binary XML (AXML) and resources.arsc decoder from APK, raw AndroidManifest.xml or raw resources.arsc.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_dinamik_recete`

Android dynamic-analysis recipe generation.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `ok`, `recete`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_forensics_inspect`

Inspect Android .ab backup archives (zlib TAR) and offline Android bugreports (sections, services, crashes) without adb.

- Input fields:
  - `limit` (integer, optional)
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_jni`

Extract static JNI bindings from native source text (offline).

- Input fields:
  - `dosya` (string, optional)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `text` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_jni_map`

[FAST OFFLINE, NO JAVA] Pure-TS APK/DEX ACC_NATIVE <-> embedded .so ELF JNI bridge mapper (Java_* matches, JNI_OnLoad dynamic libs, orphan exports, security posture classes).

- Input fields:
  - `max_dex_classes` (integer, optional)
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_recete_dogrula`

Dry-run validation of a recipe.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `adim_sayisi`, `arac`, `ok`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_angr_explore`

Symbolically explore a program. Real binaries run through angr (needs Python with angr; set REA_ANGR_PYTHON to pick the interpreter) with optional find/avoid addresses; REAVM test programs run in the built-in interpreter.

- Input fields:
  - `avoid` (string, optional)
  - `find` (string, optional)
  - `path` (string, required)
  - `timeout_sec` (integer, optional)
- outputSchema: present (fields: `arac`, `arch`, `constraints`, `engine`, `entry`, `found_stdin`, `ok`, `paths`, `stashes`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_anti_analysis_scan`

[FAST OFFLINE] Detect Anti-Debug (PEB/NtQuery/ptrace/TracerPid), Anti-Frida, Anti-VM/Sandbox (VMware/VBox/KVM/CPUID/RDTSC) and Anti-Root/Jailbreak indicators with offsets and score.

- Input fields:
  - `max_bytes` (integer, optional)
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_aot_detect`

NativeAOT sinyali.

- Input fields:
  - `b64dosya` (string, required)
  - `metin` (string, optional)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_aot_objc`

ObjC dispatch izleri.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_aot_profile`

AOT string scan plus a CLR runtime header when the PE COM directory points at a COR20 header. major, minor, flags, and entryPoint come from that header. iskelet stays true because ObjC and Swift remain string scans.

- Input fields:
  - `b64dosya` (string, required)
  - `metin` (string, optional)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_aot_swift`

Swift dispatch izleri.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_api_hash_emu`

[FAST OFFLINE] 180+ Win32/NTAPI hash resolver (ROR13/ROR7/DJB2/FNV1a/CRC32/SDBM) + isolated gas-limited pure-TS x86/x64 decryptor micro-emulator.

- Input fields:
  - `hex_code` (string, optional)
  - `max_steps` (integer, optional)
  - `mode` (enum, optional)
  - `offset` (integer, optional)
  - `path` (string, optional)
- outputSchema: present (fields: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apk_signature`

Inspect APK Signature Schemes v1 (JAR), v2, v3, and v3.1, extract signer X.509 certificates, and detect Janus/signing anomalies.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apk_splits`

Read split APK roles and zip entry counts from a directory. Does not run apktool.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `apkler`, `arac`, `dizin`, `ok`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apktool_build`

Decode dizinden APK rebuild.

- Input fields:
  - `dir` (string, required)
  - `out` (string, required)
- outputSchema: present (fields: `arac`, `ciktiApk`, `ok`, `proje`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_caps`

apktool capability probe.

- Input fields: none
- outputSchema: present (fields: `aapt2`, `aapt2Tamam`, `apktool`, `arac`, `ok`, `surumGozlem`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_decode`

APK decode (resource).

- Input fields:
  - `apk_path` (string, required)
  - `out` (string, required)
- outputSchema: present (fields: `apk`, `arac`, `ciktiDir`, `ok`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_framework`

Framework APK kurulumu.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `apk`, `arac`, `ok`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_info`

apktool+aapt2 versions.

- Input fields: none
- outputSchema: present (fields: `arac`, `ok`, `surum`, `surumGozlem`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_resources`

List apktool res/values locale tables with bounded paging.

- Input fields:
  - `limit` (integer, optional)
  - `locale` (string, optional)
  - `offset` (integer, optional)
  - `projeDir` (string, required)
- outputSchema: present (fields: `arac`, `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_app_graph`

Project an application graph from supplied nodes/edges JSON (bounded).

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apple_bundle`

Bundle anatomisi.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apple_macho`

Mach-O sihir + dyld listesi.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apple_plist`

Info.plist anahtar okuma.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_artifact_query`

[ZERO-LOSS MEMORY] Filter, grep, paginate, or cluster ('cluster') SHA-256 verified retained artifacts.

- Input fields:
  - `artifact_id` (string, required)
  - `artifact_ids` (string[], optional)
  - `grep` (string, optional)
  - `imported_node_id` (string, optional)
  - `key` (string, optional)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `path_prefix` (string, optional)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_auditlog_inspect`

Inspect an auditd text log offline: record count, types and timestamps.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `dosya`, `ok`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_autopilot`

[START HERE / AUTO-PILOT] Autonomous single-call offline triage across 25+ file, archive, mobile, firmware, ML, Web3, game, crash, and directory scenarios. Runs all safe offline tools at 0 extra LLM tokens, correlates a 0-100 risk score, recommends Top-K MoE experts, and raises structured needs_agent_decision escalations only when agent reasoning or permission is needed.

- Input fields:
  - `goal` (string, optional)
  - `include_evidence` (boolean, optional)
  - `max_dir_targets` (integer, optional)
  - `path` (string, required)
  - `svd_xml` (string, optional)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_beam_inspect`

Inspect an Erlang BEAM file offline: FOR1/BEAM chunk table with truncation flag.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `dosya`, `ok`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_behavior_full`

Behavior report in a single call.

- Input fields:
  - `api` (string, required)
  - `net` (string, optional)
- outputSchema: present (fields: `bulgular`, `cizelge`, `ok`, `ozet`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_behavior_timeline`

Event timeline + summary.

- Input fields:
  - `olaylar` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_best_motor`

Best engine for a target type (scored).

- Input fields:
  - `adaylar` (string[], required)
  - `tip` (string, required)
- outputSchema: absent
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_binary_hardening`

Cross-format (PE/ELF/Mach-O) mitigations, 0-100 score, risks, adjustable table budget.

- Input fields:
  - `max_table_entries` (integer, optional)
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_bindiff_fonksiyonlar`

Binary fonksiyon listesi (ad/adres + hash).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `bicim`, `dosya`, `fonksiyonlar`, `istatistik`, `ok`, `sayi`, `sembollu`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_bindiff_karsilastir`

Function-level diff between two versions.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `arac`, `aynen`, `cikarilan`, `degisen`, `eklenen`, `eski`, `istatistik`, `ok`, `ozet`, `yeni`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_browser_caps`

Browser capability probe.

- Input fields: none
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_click`

Click + post-click state.

- Input fields:
  - `selector` (string, required)
  - `url` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_compare`

Compare offline HAR captures or PNG screenshots (region diff + optional diff image).

- Input fields:
  - `a` (string, required)
  - `b` (string, required)
  - `diff_image_path` (string, optional)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `regions` (object[], optional)
  - `threshold` (integer, optional)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_browser_har_import`

HAR import (offline summary + retained paging).

- Input fields:
  - `detail` (enum, optional)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_nav`

Open a page + title.

- Input fields:
  - `url` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_scenario`

Scenario recording.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_shot`

Full-page screenshot.

- Input fields:
  - `out` (string, required)
  - `url` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_targets`

List CDP targets from the configured endpoint (no browser launch).

- Input fields: none
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_byte_entropy`

Sliding-window Shannon entropy, chi-square randomness, per-section entropy, and packed/encrypted region detection.

- Input fields:
  - `path` (string, required)
  - `threshold` (number, optional)
  - `window_size` (integer, optional)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_capability_matrix`

[FAST OFFLINE] CAPA-Lite behavioral & MITRE ATT&CK engine: correlates PE/ELF/Mach-O/APK APIs, permissions, crypto & anti-analysis into 35+ multi-indicator techniques.

- Input fields:
  - `max_bytes` (integer, optional)
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_config_suggest`

MCP config snippet for the engines found.

- Input fields:
  - `bulunan` (string[], required)
- outputSchema: present (fields: `snippet`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_console_yakala`

Console messages.

- Input fields:
  - `url` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_coverage`

Coverage ratio.

- Input fields:
  - `incelenen` (integer, required)
  - `toplam` (integer, required)
- outputSchema: present (fields: `arac`, `kalan`, `ok`, `oran`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_append`

Append a crash event.

- Input fields:
  - `olay` (string, required)
  - `olaylar` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_hint`

Crash ipucu.

- Input fields:
  - `olaylar` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_kayit_parse`

Crash notu parse.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `arac`, `ok`, `registerlar`, `sinyal`, `threadSayisi`, `threadler`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_ozet`

Crash summary.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `arac`, `ilkFrame`, `ok`, `registerSayisi`, `sinyal`, `threadSayisi`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_timeline`

Crash timeline.

- Input fields:
  - `olaylar` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crypto_constants`

[FAST OFFLINE] Findcrypt-style scanner for 20+ crypto tables/IVs (AES S-Box, ChaCha20, SHA-256/512, MD5, CRC32, Blowfish, DES, SM4, TEA/XTEA, Curve25519, Base64) with PE section/RVA mapping.

- Input fields:
  - `max_bytes` (integer, optional)
  - `max_hits` (integer, optional)
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_cutter_caps`

Cutter/rizin capability probe.

- Input fields: none
- outputSchema: present (fields: `arac`, `ok`, `pdc`, `surum`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_decompile`

Cutter pseudo-decompilation.

- Input fields:
  - `addr` (string, required)
  - `path` (string, required)
- outputSchema: present (fields: `addr`, `arac`, `hedef`, `kaynak`, `kod`, `not`, `ok`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_disasm`

Cutter/rizin disassembly.

- Input fields:
  - `addr` (string, required)
  - `path` (string, required)
- outputSchema: present (fields: `addr`, `arac`, `hedef`, `ok`, `ops`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_funcs`

Cutter/rizin fonksiyon listesi.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `fonksiyonlar`, `hedef`, `ok`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_strings`

[EXTERNAL] Cutter/rizin string list (prefer reaplus_file_strings for fast offline strings).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `hedef`, `ok`, `strings`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_xrefs`

Cutter/rizin xref listesi.

- Input fields:
  - `addr` (string, required)
  - `path` (string, required)
- outputSchema: present (fields: `addr`, `arac`, `hedef`, `ok`, `xrefs`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_deb_inspect`

Inspect a Debian .deb package offline: ar members and control.tar file list. Does not extract or install.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `dosya`, `ok`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_devicetree_inspect`

Inspect a devicetree blob (DTB) offline: node names and properties with bounds checks.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `dosya`, `ok`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_diff_match`

Function matching (JSON arrays).

- Input fields:
  - `a` (string, required)
  - `b` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_diff_summary`

Added/removed summary.

- Input fields:
  - `a` (string, required)
  - `b` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dos_com`

COM tespiti.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dos_int21`

INT21 call scan.

- Input fields:
  - `b64` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dos_mz`

MZ header check.

- Input fields:
  - `b64` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dos_psp`

PSP struct parse.

- Input fields:
  - `b64` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dosya_izi`

File write/read from API events.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dotnet_cil`

CIL method dump (dnfile).

- Input fields:
  - `filtre` (string, optional)
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `assembly`, `dosya`, `filtre`, `method_sayisi`, `methods`, `not`, `ok`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_dotnet_cil_inspect`

[FAST OFFLINE] Pure-TS ECMA-335 .NET metadata + CIL opcode disassembler (#US strings, MethodDef IL, obfuscators) and Unity IL2CPP global-metadata.dat literal extractor.

- Input fields:
  - `max_methods` (integer, optional)
  - `max_us_strings` (integer, optional)
  - `method_filter` (string, optional)
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dotnet_metadata`

Assembly metadata okuma.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `clr`, `dosya`, `not`, `ok`, `okuyucu`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_dwarf_ozet`

ELF DWARF summary.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `dosya`, `fonksiyonAdlari`, `ok`, `subprogramSayisi`, `unitSayisi`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_electron_fuses`

Read Electron fuse wire bytes after the fuse sentinel. Does not launch Electron.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `declaredLength`, `dosya`, `eksikFuseler`, `fuses`, `kapsama`, `not`, `ok`, `surum`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_electron_ipc`

Extract static IPC channels from Electron source text (offline, no execution).

- Input fields:
  - `dosya` (string, optional)
  - `text` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_electron_window`

Classify BrowserWindow constructor option keys. Does not open a window.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `arac`, `bilinen`, `bilinmeyen`, `calisiyor`, `ok`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_elf_deep`

Deep ELF inspection: Notes, PT_DYNAMIC symbols, load bases, Linux .ko, ABI profile, debuglink CRC32.

- Input fields:
  - `candidate_path` (string, optional)
  - `max_candidate_bytes` (integer, optional)
  - `max_symbols` (integer, optional)
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evidence_bundle`

Assemble an evidence bundle.

- Input fields:
  - `ogeler` (string, required)
  - `sakli` (string, required)
- outputSchema: present (fields: `digest`, `items`, `retained`, `tools_sha256`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evidence_markdown`

Verify a reaplus_evidence_bundle JSON and render a deterministic redacted Markdown triage report.

- Input fields:
  - `text` (string, required)
  - `title` (string, optional)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evidence_verify`

Verify an evidence bundle.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `ok`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evm_disasm`

EVM bytecode disassembly (offline).

- Input fields:
  - `hex` (string, required)
- outputSchema: present (fields: `arac`, `detay`, `ok`, `ozet`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evm_selector`

EVM 4-byte selector (keccak, offline).

- Input fields:
  - `sig` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evm_selectors`

EVM selector candidates.

- Input fields:
  - `hex` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evm_stats`

EVM opcode statistics.

- Input fields:
  - `hex` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evtx_inspect`

Inspect Windows Event Log (.evtx) binary chunks, record timestamps, UTF-16LE strings, and security-critical Event IDs.

- Input fields:
  - `limit` (integer, optional)
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_expert_gate`

[MOE GATE] Activate Top-K domain experts (out of 14 covering all 296 tools) by natural-language intent, target path, or explicit expert IDs. Returns only the active expert tool schemas for reaplus_expert_run without bloating context.

- Input fields:
  - `experts` (string[], optional)
  - `intent` (string, optional)
  - `path` (string, optional)
  - `top_k` (integer, optional)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_expert_run`

[MOE EXECUTOR] WARNING: this runs the named tool, including tools that write files, start programs or touch live processes. Check the 'tool' argument before approving. Execute any ReaPlus domain expert tool on demand (even when hidden in REA_TOOLSETS=moe) through the full security, arg-normalization, error-recovery, and zero-loss artifact spillover pipeline.

- Input fields:
  - `arguments` (object, optional)
  - `tool` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_fallback`

Birincil yoksa yedek zincir.

- Input fields:
  - `birincil` (string, required)
  - `mevcut` (string[], required)
- outputSchema: absent
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_file_strings`

[FAST OFFLINE] Bounded ASCII/UTF-16LE string extractor with automatic IOC categorization (URLs redacted, IPs, paths, APIs) and paging.

- Input fields:
  - `include_utf16` (boolean, optional)
  - `limit` (integer, optional)
  - `min_length` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, required)
  - `pattern` (string, optional)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_firmware_caps`

Firmware capability probe.

- Input fields: none
- outputSchema: present (fields: `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_firmware_extract`

Firmware extraction.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_firmware_fs_inspect`

Inspect firmware/containers offline: romfs, ISO9660+RockRidge, SquashFS, cpio, Intel IFD, Coreboot, TRX, OTA, FPGA, Chromium .pak.

- Input fields:
  - `extract_path` (string, optional)
  - `limit` (integer, optional)
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_firmware_handoff`

Firmware handoff notu.

- Input fields:
  - `neden` (string, required)
  - `path` (string, required)
- outputSchema: present (fields: `handoff`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_firmware_mmio_scan`

Scan raw firmware/ELF for ARM64 MOVZ/MOVK and 32-bit literal MMIO peripheral addresses with optional CMSIS-SVD XML register mapping.

- Input fields:
  - `limit` (integer, optional)
  - `path` (string, required)
  - `svd_xml` (string, optional)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_aot_header`

Dart AOT f5 snapshot header (magic/version/simulator, bounded).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_blutter`

Dart analysis via Blutter (honest error if missing).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `izler`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_payload`

Flutter payload izleri.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `izler`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_scan`

Flutter/Dart izi tarama.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `buildId`, `dartMi`, `motor`, `ok`, `summary`, `tool`, `tur`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_snapshot`

Flutter AOT snapshot info (Dart magic + version).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `dartMi`, `dartSurumu`, `details`, `izolasyon`, `magic`, `ok`, `summary`, `tool`, `tur`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_frida_api`

API tracer (isim+args+retval).

- Input fields:
  - `desen` (string, optional)
  - `pid` (integer, required)
- outputSchema: present (fields: `arac`, `cagrilar`, `ok`, `pid`, `sayi`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_cond`

Conditional breakpoint.

- Input fields:
  - `adres` (string, required)
  - `kosul` (string, required)
  - `pid` (integer, required)
- outputSchema: present (fields: `adres`, `arac`, `hitSayisi`, `ok`, `pid`, `tuttu`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_pause`

Suspend the target process (NtSuspend).

- Input fields:
  - `pid` (integer, required)
- outputSchema: present (fields: `arac`, `durum`, `ok`, `pid`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_resume`

Resume a suspended process.

- Input fields:
  - `pid` (integer, required)
- outputSchema: present (fields: `arac`, `durum`, `ok`, `pid`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_stalker`

Stalker call tracing.

- Input fields:
  - `pid` (integer, required)
  - `sure_ms` (integer, optional)
- outputSchema: present (fields: `arac`, `cagrilar`, `ok`, `pid`, `sayi`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_step`

Next-instruction emulation.

- Input fields:
  - `adres` (string, optional)
  - `pid` (integer, required)
- outputSchema: present (fields: `adres`, `arac`, `ok`, `pid`, `sonraki`, `vurdu`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_fs_diff`

Snapshot diff.

- Input fields:
  - `once` (string, required)
  - `sonra` (string, required)
- outputSchema: present (fields: `kayıt`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_fs_snapshot`

Dizin snapshot.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `kayıt`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_fwimage_inspect`

Inspect firmware image headers offline (UBI EC/VID, DTBO, Image4 DER header-only).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `dosya`, `ok`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_game_archive_inspect`

Inspect game archives offline: Unreal Engine .pak footer, UnityFS/Addressables/SerializedFile, and Sony PSP PBP / PARAM.SFO.

- Input fields:
  - `limit` (integer, optional)
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ghidra_analyze`

Ghidra headless import and analysis (with optional -processor language ID).

- Input fields:
  - `path` (string, required)
  - `processor` (string, optional)
- outputSchema: present (fields: `arac`, `hedef`, `log`, `ok`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_apply_signature`

Apply a function prototype/name in the ephemeral Ghidra project (headless only).

- Input fields:
  - `addr` (string, required)
  - `path` (string, required)
  - `signature` (string, required)
- outputSchema: present (fields: `addr`, `arac`, `hedef`, `ok`, `sonuc`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_batch_decompile`

Batch-decompile up to 50 addresses in one call (bounded headless runs).

- Input fields:
  - `addrs` (string, required)
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `hedef`, `ok`, `sonuclar`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ghidra_decompile`

Ghidra pseudo-code.

- Input fields:
  - `addr` (string, required)
  - `path` (string, required)
- outputSchema: present (fields: `addr`, `arac`, `hedef`, `kod`, `ok`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_define_type`

Define a struct/typedef/function type in the ephemeral Ghidra project from JSON spec.

- Input fields:
  - `path` (string, required)
  - `spec` (string, required)
- outputSchema: present (fields: `arac`, `hedef`, `ok`, `sonuc`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_disasm`

Ghidra disassembly.

- Input fields:
  - `addr` (string, required)
  - `path` (string, required)
- outputSchema: present (fields: `addr`, `arac`, `hedef`, `kod`, `ok`, `sayi`, `talimatlar`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_funcs`

Ghidra fonksiyon listesi.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `fonksiyonlar`, `hedef`, `ok`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_strings`

[HEAVY/EXTERNAL] Ghidra headless string list (prefer reaplus_file_strings for fast offline strings).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `hedef`, `ok`, `strings`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_trace`

Snapshot -> Ghidra Trace import.

- Input fields:
  - `kayit` (string, required)
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `hedef`, `ok`, `sonuc`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_vt`

Function diff of two binaries (version tracking).

- Input fields:
  - `eski` (string, required)
  - `yeni` (string, required)
- outputSchema: present (fields: `arac`, `degisen`, `eklenen`, `eski`, `ok`, `ozet`, `silinen`, `yeni`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_xrefs`

Ghidra xref listesi.

- Input fields:
  - `addr` (string, required)
  - `path` (string, required)
- outputSchema: present (fields: `addr`, `arac`, `hedef`, `ok`, `xrefs`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_go_buildinfo`

Go build-id + module dependencies.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_go_funclines`

Go function + file:line map.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_go_goresym`

GoReSym analysis (honest error if missing).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_go_module`

Go module info.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_go_version`

Go version fingerprint.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_gpu_header_inspect`

Inspect GPU asset headers offline (DDS/KTX2/GLB declared fields only).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `dosya`, `ok`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_guided_workflows`

List guided workflow descriptors over registered rea tools (no execution).

- Input fields:
  - `id` (string, optional)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_hap_liste`

HAP dosya listesi.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `dosya`, `dosyalar`, `ok`, `sayi`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_hap_manifest`

HAP manifest (bundle/version).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `bundleName`, `dosya`, `kaynak`, `ok`, `version`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_hook_yara_synth`

[FAST OFFLINE] Canonical ImpHash/RichHash/256-bit fuzzy similarity fingerprinter + self-verified YARA-X rule, Frida trace JS & x64dbg script synthesizer.

- Input fields:
  - `compare_with` (string, optional)
  - `outputs` (enum[], optional)
  - `path` (string, required)
  - `rule_name` (string, optional)
- outputSchema: present (fields: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_hopper_istek`

Hopper request-file generation.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `adresler`, `arac`, `hedef`, `hopper`, `istekDosyasi`, `ok`)
- annotations: present (destructiveHint=true, readOnlyHint=false)

### `reaplus_hopper_tara`

Dosyada string/regex tarama.

- Input fields:
  - `desen` (string, required)
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `desen`, `eslesmeler`, `hedef`, `ok`, `regex`, `sayi`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ida_flirt`

String-based compiler/library guess (not a real FLIRT signature; if IDA is installed, validate with reaplus_ida_idb output applied as a signature in IDA).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `eslesmeler`, `guven`, `hedef`, `idaMevcut`, `kutuphane`, `method`, `not`, `ok`, `sayi`, `surumler`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ida_hexrays_caps`

Probe Hex-Rays IDA headless MCP readiness (protocol: hexrays).

- Input fields: none
- outputSchema: present (fields: `arac`, `kurulu`, `neden`, `ok`, `protocol`, `yol`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ida_idb`

IDB batch generation (idat).

- Input fields:
  - `out` (string, required)
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `hedef`, `idat`, `idb`, `ok`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_il2cpp_dump`

Dump via Il2CppDumper (honest error if missing).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `cikti`, `dosya`, `dosyaSayisi`, `log`, `ok`, `ozet`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_il2cpp_metadata`

IL2CPP global-metadata counts with per-call adjustable budgets.

- Input fields:
  - `binary_path` (string, optional)
  - `max_file_bytes` (integer, optional)
  - `max_native_link_bytes` (integer, optional)
  - `max_structures` (integer, optional)
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `assemblySayisi`, `dosya`, `goruntuSayisi`, `metodSayisi`, `not`, `ok`, `ozet`, `sinifSayisi`, `surum`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_il2cpp_methods`

IL2CPP method signatures (honest flag when truncated).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `dosya`, `imzaSayisi`, `imzalar`, `metodSayisi`, `not`, `ok`, `sinirli`, `surum`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ilspy_decompile`

.NET C# decompile.

- Input fields:
  - `out` (string, required)
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `ciktiDir`, `cs_sayisi`, `dosya`, `not`, `ok`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_investigate`

Automatic investigation plan (sniff + score + fallbacks).

- Input fields:
  - `path` (string, required)
  - `soru` (string, optional)
- outputSchema: present (fields: `arac`, `intelligence`, `motor`, `ok`, `plan`, `skor`, `tip`, `yedekler`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jadx_class_view`

Bounded class view over existing jadx output (fields/methods pages).

- Input fields:
  - `ciktiDir` (string, required)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `sinif` (string, required)
- outputSchema: present (fields: `details`, `dosya`, `ok`, `sinif`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jadx_classes`

APK class list.

- Input fields:
  - `apk_path` (string, required)
- outputSchema: present (fields: `arac`, `hatali_sinif`, `ok`, `siniflar`, `toplam_sinif`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_jadx_decompile`

Decompile a single APK class.

- Input fields:
  - `apk_path` (string, required)
  - `out` (string, required)
  - `sinif` (string, required)
- outputSchema: present (fields: `arac`, `bayt`, `ciktiDir`, `dosya`, `hatali_sinif`, `ok`, `sinif`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_jadx_full`

APK tam decompile.

- Input fields:
  - `apk_path` (string, required)
  - `out` (string, required)
- outputSchema: present (fields: `arac`, `ciktiDir`, `hatali_sinif`, `java_dosya_sayisi`, `ok`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_jadx_manifest`

[NEEDS JAVA/JADX] APK manifest summary (prefer reaplus_android_axml_inspect for instant zero-Java offline decoding).

- Input fields:
  - `apk_path` (string, required)
- outputSchema: present (fields: `aktiviteler`, `apk`, `arac`, `hatali_sinif`, `izinler`, `ok`, `paket`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_jadx_method_view`

Bounded method body view over existing jadx output.

- Input fields:
  - `ciktiDir` (string, required)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `sinif` (string, required)
  - `yontem` (string, required)
- outputSchema: present (fields: `details`, `dosya`, `ok`, `sinif`, `tool`, `yontem`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jadx_methods`

Method list from decompile output.

- Input fields:
  - `dir` (string, required)
- outputSchema: present (fields: `arac`, `methodlar`, `ok`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jadx_read`

Read a decompiled class (400 lines).

- Input fields:
  - `dir` (string, required)
  - `sinif` (string, required)
- outputSchema: present (fields: `arac`, `dosya`, `ok`, `satirlar`, `toplam_satir`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jadx_xrefs`

Term search across decompile output.

- Input fields:
  - `dir` (string, required)
  - `terim` (string, required)
- outputSchema: present (fields: `arac`, `kayitlar`, `ok`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jeb_sorgu`

JEB MCP sorgusu.

- Input fields:
  - `govde` (string, optional)
  - `url` (string, required)
  - `yontem` (string, required)
- outputSchema: present (fields: `arac`, `durum`, `govde`, `ok`, `url`, `yontem`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_jeb_units`

List JEB units from a bridge script output file (bounded paging).

- Input fields:
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_bundle`

Bundle summary.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_deobfuscate`

[FAST OFFLINE] Pure-TS JS deobfuscator, Hermes HBC bytecode & RN .jsbundle extractor, Webpack chunks, VLQ SourceMap, Electron ASAR/IPC.

- Input fields:
  - `path` (string, required)
  - `sourcemap_path` (string, optional)
- outputSchema: present (fields: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_export_shape`

Export shape.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_require`

Require/import graph (#imports/exports wildcards + imported_node_id filter).

- Input fields:
  - `imported_node_id` (string, optional)
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_runtime_observe`

Statically observe JS tool registrations and fetch/XHR endpoints (no execution).

- Input fields:
  - `detail` (enum, optional)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `text` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_source_bundle`

Compare source-map sources with bundle modules (added/removed/shared).

- Input fields:
  - `bundle` (string, required)
  - `limit` (integer, optional)
  - `map` (string, required)
  - `offset` (integer, optional)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_sourcemap`

Source-map resolution.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_kb_annotate`

Persistent per-target (SHA-256) RE Knowledge Base: upsert, get, list, search, or delete function renames, comments, C signatures, and tags across sessions.

- Input fields:
  - `action` (enum, optional)
  - `address` (string, optional)
  - `comment` (string, optional)
  - `confidence` (number, optional)
  - `name` (string, optional)
  - `query` (string, optional)
  - `tag` (string, optional)
  - `tags` (string[], optional)
  - `target` (string, required)
  - `type_sig` (string, optional)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=true, readOnlyHint=false)

### `reaplus_kb_export`

Export a target's persistent RE Knowledge Base as a ready-to-import Ghidra Python, IDAPython, x64dbg (.dd64), Radare2, Markdown, or JSON script.

- Input fields:
  - `format` (enum, required)
  - `module_name` (string, optional)
  - `target` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_kuna_caps`

Probe a caller-installed Kuna binary (REA_KUNA_BIN or PATH).

- Input fields: none
- outputSchema: present (fields: `arac`, `kurulu`, `neden`, `ok`, `surum`, `yol`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_kuna_selection`

Kuna engine selection for a target (decision only; no analysis run).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `fallback_engine`, `hedef`, `hedef_turu`, `kurulu`, `neden`, `ok`, `secilen`, `yol`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_legacy_native_inspect`

Inspect legacy/installer Windows binaries offline: AutoIt, AutoHotkey, Delphi/C++Builder DFM (TPF0), Classic VB5/VB6, Nuitka, and Squirrel.Windows RELEASES.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_lldb_script`

Run an LLDB command script against a program. The script can EXECUTE THE TARGET. Needs lldb (REA_LLDB_PATH or PATH). REALDB test images are stepped by the built-in interpreter.

- Input fields:
  - `path` (string, required)
  - `script` (string, required)
- outputSchema: present (fields: `arac`, `engine`, `ok`, `output`, `pc`, `stop_reason`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_macho_classdump`

class-dump output (honest error if missing).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_function_starts`

Decode LC_FUNCTION_STARTS ULEB128 addresses (thin or first FAT slice).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_info`

Mach-O header (architecture + file type).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_loads`

Mach-O load commands (segment/dylib).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_objc`

ObjC class/category list (read-only).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_otool`

otool output (honest error if missing).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_managed_compare`

Managed member diff.

- Input fields:
  - `a` (string, required)
  - `b` (string, required)
- outputSchema: present (fields: `arac`, `detay`, `ok`, `ozet`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_managed_import`

Reconstruction import.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `detay`, `ok`, `ozet`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_managed_verify`

Native dependency verification.

- Input fields:
  - `beklenen` (string, required)
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `detay`, `ok`, `ozet`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mem_dump_info`

Summarize a Windows minidump of any size via reaplus-mem: modules, thread and region counts, architecture.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arch`, `bytes`, `modules`, `ok`, `regions`, `threads`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mem_dump_scan`

Search the memory saved in a Windows minidump for a byte pattern with ?? wildcards, or a typed value (value + type).

- Input fields:
  - `limit` (integer, optional)
  - `path` (string, required)
  - `pattern` (string, optional)
  - `type` (enum, optional)
  - `value` (number | string, optional)
- outputSchema: present (fields: `matches`, `ok`, `truncated`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mem_modules`

List the loaded modules of a live process (name, base, size, path) via reaplus-mem.

- Input fields:
  - `pid` (integer, required)
- outputSchema: present (fields: `modules`, `ok`, `truncated`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_mem_pointers`

Find pointer chains leading to an address in a live process.

- Input fields:
  - `address` (string, required)
  - `depth` (integer, optional)
  - `limit` (integer, optional)
  - `max_offset` (integer, optional)
  - `pid` (integer, required)
- outputSchema: present (fields: `chains`, `ok`, `truncated`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_mem_read`

Read up to 64 KiB of a live process via reaplus-mem, as hex or (as: strings) as its ASCII/UTF-16 strings.

- Input fields:
  - `address` (string, required)
  - `as` (enum, optional)
  - `length` (integer, required)
  - `min_len` (integer, optional)
  - `pid` (integer, required)
- outputSchema: present (fields: `address`, `hex`, `length`, `ok`, `strings`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_mem_regions`

List the committed memory regions of a live process (base, size, protection, type) via reaplus-mem.

- Input fields:
  - `pid` (integer, required)
- outputSchema: present (fields: `ok`, `regions`, `truncated`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_mem_scan`

Search a live process for a byte pattern with ?? wildcards, or a typed value (value + type). 'protect' keeps regions with those r/w/x rights, 'module' searches one module, 'addresses' re-checks earlier hits.

- Input fields:
  - `addresses` (string[], optional)
  - `limit` (integer, optional)
  - `module` (string, optional)
  - `pattern` (string, optional)
  - `pid` (integer, required)
  - `protect` (string, optional)
  - `type` (enum, optional)
  - `value` (number | string, optional)
- outputSchema: present (fields: `matches`, `ok`, `scanned_bytes`, `skipped_bytes`, `truncated`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_mem_write`

WARNING: changes the memory of a live process. Writes up to 4096 hex bytes and returns the old ones. Needs onay: true (ask the user first). Refuses system processes and this server.

- Input fields:
  - `address` (string, required)
  - `hex` (string, required)
  - `onay` (boolean, required)
  - `pid` (integer, required)
- outputSchema: present (fields: `address`, `new`, `ok`, `old`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_minidump_inspect`

Inspect a Windows Minidump (.dmp MDMP) offline: streams, system info, modules, threads, crash exception code and faulting module+RVA.

- Input fields:
  - `limit` (integer, optional)
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mips_funcs`

MIPS function pre-scan.

- Input fields:
  - `b64` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mips_psp_profile`

DOS INT 21h and MIPS JAL scan. An ELF32 MIPS header adds machine, entry, and flags read from the file. iskelet stays true because the JAL scan is not a function list.

- Input fields:
  - `b64` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_missing_reason`

Missing tool + install command.

- Input fields:
  - `eksik` (string, required)
  - `platform` (string, optional)
- outputSchema: present (fields: `alternatif`, `eksik`, `kur`, `neden`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_model_inspect`

Inspect ML models (GGUF, Safetensors, PyTorch ZIP) and run a safe non-executing static Pickle opcode audit for RCE gadgets.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_net_capture`

Local network capture (HAR).

- Input fields:
  - `url` (string, required)
- outputSchema: present (fields: `kayıt`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_obligation_advance`

Halka ilerletme.

- Input fields:
  - `bulgu` (string, required)
  - `defter` (string, required)
  - `kod` (string, required)
- outputSchema: present (fields: `links`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_obligation_close`

Seal the ledger.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `kapatıldı`, `links`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_obligation_ledger`

Defter kurma.

- Input fields:
  - `bulgular` (string[], required)
  - `evidence_digest` (string, required)
  - `tools_sha256` (string, required)
- outputSchema: present (fields: `evidence_digest`, `kapatıldı`, `ledger_id`, `links`, `tools_sha256`)
- annotations: present (destructiveHint=false, idempotentHint=false, openWorldHint=false, readOnlyHint=true)

### `reaplus_obligation_summary`

Ledger state counts, coverage and open findings.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `acik_bulgular`, `coverage_percent`, `durumlar`, `kapatildi`, `total`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_obligation_verify`

Chain verification.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `eksik`, `ok`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_oci_inspect`

Inspect an OCI image layout offline: layout version, index manifests and blob digest verification. Does not pull.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `dosya`, `ok`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_packer_identify`

Identify 20+ PE/ELF packers, protectors and installers offline (UPX, Themida, VMProtect, Enigmavb, ASPack, MPRESS, NSIS, Inno, PyInstaller, AutoIt) with section entropy.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_patch_diff`

[FAST OFFLINE] Zero-Ghidra opcode-normalized N-day & security patch differ (relocation-invariant function matching, branch/bounds delta, hardening & string diff).

- Input fields:
  - `max_candidates` (integer, optional)
  - `new_path` (string, required)
  - `old_path` (string, required)
- outputSchema: present (fields: `details`, `new_path`, `ok`, `old_path`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pcap_oku`

PCAP stream reassembly. With a keylog file, real TLS is decrypted through tshark (REA_TSHARK_PATH, PATH or the default Wireshark folder).

- Input fields:
  - `keylog` (string, optional)
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pcap_packets`

Bounded classic-pcap packet inventory (producer limits explicit).

- Input fields:
  - `limit` (integer, optional)
  - `max_captured_bytes_per_packet` (integer, optional)
  - `max_packets` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, required)
  - `total_scan_cap` (integer, optional)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pcap_streams_ja3`

[FAST OFFLINE] Pure-TS PCAP/PCAPNG TCP stream reassembly (HTTP/WebSocket/Protobuf preview), TLS ClientHello SNI/ALPN + MD5 JA3 fingerprinting, and DNS DGA/tunnel detection.

- Input fields:
  - `max_packets` (integer, optional)
  - `max_streams` (integer, optional)
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pdb_indir`

Download a PDB from the Microsoft symbol server using the CodeView RSDS record in the PE debug directory + integrity + cache.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `cache`, `dosya`, `guid`, `ok`, `pdb`, `url`, `yas`, `yol`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_pdb_yolu`

PE debug dizininden PDB yolu.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `dosya`, `guid`, `ok`, `pdb`, `yas`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_deep`

Deep PE inspection: Authenticode/PKCS#7 signer names, Load Config (CFG/SafeSEH/Cookie), and Resource/VersionInfo/Manifest.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_imports`

PE import listesi.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `dlls`, `dosya`, `fonksiyonlar`, `not`, `ok`, `sayi`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_info`

PE header info.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `bit`, `dosya`, `entry`, `entry_hex`, `machine`, `machine_hex`, `ok`, `section_sayisi`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_overlay`

PE overlay size, certificate table and load-config summary (offline, bounded).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `details`, `dosya`, `ok`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_sections`

PE section tablosu.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `bolumler`, `dosya`, `ok`, `sayi`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pkg_inspect`

Inspect a macOS flat .pkg (xar) offline: header and bounded TOC member list. Does not extract or install.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `dosya`, `ok`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pro_bridges_caps`

Probe optional pro RE bridges (FLARE FLOSS, Unicorn, Binary Ninja MCP, Ghidra FindTypeRefs) and optionally run bounded FLOSS string decoding.

- Input fields:
  - `mode` (enum, optional)
  - `path` (string, optional)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_process_caps`

Process capability probe.

- Input fields: none
- outputSchema: present (fields: `kayıt`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_process_compare`

Pipe/PTY comparison.

- Input fields:
  - `cmd` (string, required)
- outputSchema: absent
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_process_run`

Process-run recording.

- Input fields:
  - `cmd` (string, required)
- outputSchema: present (fields: `kayıt`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_project_cache`

Inspect, prune, or clear persistent SHA-256 Ghidra and JADX analysis project caches (enables 10-30x faster repeated queries).

- Input fields:
  - `action` (enum, optional)
  - `kind` (enum, optional)
  - `max_entries` (integer, optional)
  - `sha256` (string, optional)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=true, readOnlyHint=false)

### `reaplus_protobuf_wire_decode`

[FAST OFFLINE] Schemaless Protobuf wire-format recursive decoder (hex, base64, gRPC frame, or file+offset) with inferred proto3 schema skeleton.

- Input fields:
  - `encoding` (enum, optional)
  - `input` (string, required)
  - `length` (integer, optional)
  - `offset` (integer, optional)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_protocol_infer`

[FAST OFFLINE] Multi-sample unknown binary protocol/TLV/CRC32/length/sequence auto-inferencer generating Kaitai Struct (.ksy) & Wireshark Lua dissectors.

- Input fields:
  - `encoding` (enum, optional)
  - `pcap_path` (string, optional)
  - `protocol_name` (string, optional)
  - `samples` (string[], optional)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pwn_elf_layout`

ELF layout + mitigation.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pwn_gadgets`

Gadget ipucu.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pyc_inspect`

Inspect a CPython .pyc header offline: magic, flags, timestamp or hash fields.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `dosya`, `ok`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_r2_callgraph`

r2 function call graph.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `fonksiyonlar`, `hedef`, `ok`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_r2_debug`

r2 toplu debug (bp+regs).

- Input fields:
  - `addr` (string, required)
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `bpAddr`, `cikti`, `hedef`, `not`, `ok`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_r2_esil`

r2 ESIL emulation regs.

- Input fields:
  - `addr` (string, required)
  - `path` (string, required)
- outputSchema: present (fields: `addr`, `adim`, `arac`, `hedef`, `ok`, `regs`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_raw_bytes_inspect`

Bounded file-offset hex+ASCII dump, window entropy, and hex wildcard or ASCII pattern search.

- Input fields:
  - `ascii_pattern` (string, optional)
  - `hex_pattern` (string, optional)
  - `length` (integer, optional)
  - `max_matches` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_readiness`

Reconstruction readiness score.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `arac`, `eksik`, `ok`, `seviye`, `skor`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_recon_funcs`

Pseudo-code fonksiyon listesi.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_recon_harness`

C harness iskeleti.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_recon_tag`

Vaka etiketi.

- Input fields: none
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_registry_izi`

Registry writes from API events.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_release_exposure`

Scan a file/dir inventory for exposure facts (credential names, home paths, signing fields; values never returned).

- Input fields:
  - `limit` (integer, optional)
  - `max_bytes_per_file` (integer, optional)
  - `max_files` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, optional)
  - `text` (string, optional)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_rom_inspect`

Inspect console ROM headers offline (iNES/Genesis/GBA declared fields only).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `dosya`, `ok`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_route_intent`

[START HERE / ROUTER] Route a natural-language goal (EN or TR) plus optional file path to the top 1-5 ReaPlus tools with pre-filled arguments and disambiguation notes.

- Input fields:
  - `limit` (integer, optional)
  - `path` (string, optional)
  - `question` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_scan_repo`

Repo scan (type + plan).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_scan_repo_paralel`

Parallel repo scan (pool of 4, cancellable).

- Input fields:
  - `eszamanlilik` (integer, optional)
  - `path` (string, required)
- outputSchema: present (fields: `details`, `iptalEdildi`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_session_snapshot`

Bounded snapshot of a conduit session event buffer (in-process only).

- Input fields:
  - `after` (integer, optional)
  - `limit` (integer, optional)
  - `session_id` (string, required)
  - `tail` (boolean, optional)
- outputSchema: present (fields: `arac`, `createdAt`, `engine`, `event`, `ok`, `session_id`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_sniff`

File type + engine suggestion (magic-byte).

- Input fields:
  - `b64dosya` (string, required)
- outputSchema: present (fields: `makine`, `motor`, `tip`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_sqlite_query`

Run a strictly read-only SQLite query (SELECT/WITH/PRAGMA/EXPLAIN) with row and byte budgets.

- Input fields:
  - `limit` (integer, optional)
  - `path` (string, required)
  - `sql` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_sqlite_snapshot`

Read the SQLite header, tables, full schema (columns/indexes/views/triggers via node:sqlite), and row counts read-only.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `details`, `dosya`, `ok`, `sayfaBoyutu`, `tablolar`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_storage_dump`

Cookies + localStorage.

- Input fields:
  - `url` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_string_deobfuscate`

[FAST OFFLINE] Reconstruct x86/x64 stack-strings, run 1-byte XOR sweep / multi-byte XOR key decode, Caesar shift probe, and embedded Base64 decoding.

- Input fields:
  - `max_results` (integer, optional)
  - `min_len` (integer, optional)
  - `path` (string, required)
  - `xor_key` (string, optional)
- outputSchema: present (fields: `details`, `ok`, `path`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_toolchain_identify`

Identify 16+ native/managed toolchains (Rust+cargo-auditable+UniFFI, Go, Nim, Zig, GHC, OCaml, D, Fortran, MSVC/GCC/Clang, Swift, .NET, Flutter, Electron, PyInstaller, UPX).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ttd_info`

Open a Windows time-travel trace (.run) or crash dump (.dmp) with cdb and list its modules. .run traces need the cdb that ships with WinDbg (set REA_CDB_PATH). REATD test files are parsed directly.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `engine`, `module_count`, `modules`, `ok`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_typedef_oner`

Argument-name suggestion + spread.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `arac`, `ok`, `oneriler`, `sayi`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_uefi_extract`

Extract one FFS file payload from a UEFI image to a new output path (never overwrites).

- Input fields:
  - `name` (string, optional)
  - `out` (string, required)
  - `path` (string, required)
- outputSchema: present (fields: `details`, `dosya`, `ok`, `tool`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_uefi_inspect`

Inspect a UEFI firmware image offline: FV volumes and FFS file list. Does not flash or execute.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `dosya`, `ok`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_uefi_nvram_inspect`

Inspect an EDK2 variable store (VARS) offline: header and variable names/sizes. Does not write variables.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `dosya`, `ok`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_unpack_hunt`

Guided flow for an unknown packer.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `adimlar`, `arac`, `karar`, `ok`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_unpack_try`

Automatic unpack routing.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `sonuc`, `yontem`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_upx_info`

[EXTERNAL] Check UPX compression via upx CLI (prefer reaplus_packer_identify for 20+ packers offline).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `cikti`, `dosya`, `not`, `ok`, `sikisik`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_upx_unpack`

UPX unpack.

- Input fields:
  - `out` (string, required)
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `cikti`, `dosya`, `log`, `ok`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_v8cache_inspect`

Report V8 code-cache size and first bytes with explicit unknown coverage. Does not execute cache data.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `dosya`, `ok`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_vsix_inspect`

Inspect a VSIX package offline: extension.vsixmanifest identity, targets, assets and native members. Does not install.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `dosya`, `ok`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_wasm_decode`

WASM/WAT decode (wabt).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_wasm_exports`

WAT export listesi (offline).

- Input fields:
  - `wat` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_wasm_imports`

WASM import listesi.

- Input fields:
  - `b64` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_wasm_sections`

WASM section tablosu.

- Input fields:
  - `b64` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_wasm_validate`

WASM validation (wasm-validate).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `detay`, `ok`, `ozet`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `reaplus_web3_deep_inspect`

Deep Web3 offline analysis: Solana sBPF ELF (syscalls, Anchor, Base58 IDs) and EVM bytecode (EIP-1167 proxy, ERC-1967 storage slots, Solidity CBOR metadata, PUSH4 selectors).

- Input fields:
  - `input` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_wheel_inspect`

Inspect Python wheels (.whl METADATA/WHEEL + cryptographic RECORD SHA-256 verification) and PyInstaller CArchive binaries.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_yara_scan`

Scan a file with native YARA-X (yr)/YARA or the built-in zero-dependency pure-TS YARA-Lite engine (text, nocase, wide, hex wildcards).

- Input fields:
  - `path` (string, required)
  - `rules` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `session_close`

Drop an application session and its event buffer.

- Input fields:
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
- outputSchema: present (fields: `closed`, `session_id`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `session_list`

List application sessions held in this process.

- Input fields: none
- outputSchema: present (fields: `sessions`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `session_open`

Open an application session for an engine. Returns session_id for later tool arguments.

- Input fields:
  - `engine` (enum, required)
- outputSchema: present (fields: `createdAt`, `engine`, `session_id`)
- annotations: present (destructiveHint=false, idempotentHint=false, openWorldHint=false, readOnlyHint=false)

### `static_info`

Report radare2 static-engine capabilities, r2 availability, and the open target (if any).

- Input fields:
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
- outputSchema: present (fields: `capabilities`, `engine`, `r2`, `session_id`, `target`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `strings`

Strings found in the binary (address, section, length, text).

- Input fields:
  - `limit` (integer, optional) — Max strings returned (default 200).
  - `min_length` (integer, optional) — Keep strings with length >= this (default 0).
  - `offset` (integer, optional) — Skip this many matches (default 0).
  - `section` (string, optional) — Only strings from this section, e.g. ".rodata".
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
- outputSchema: present (fields: `offset`, `session_id`, `strings`, `total`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

### `xrefs`

Cross-references to and/or from an address (code and data).

- Input fields:
  - `address` (string | number, required) — Target address as hex ("0x400200"), decimal, or flag name ("entry0").
  - `direction` (enum, optional)
  - `session_id` (string, required) — Application session id. Not an MCP protocol session.
- outputSchema: present (fields: `address`, `from`, `session_id`, `to`)
- annotations: present (openWorldHint=true, readOnlyHint=false)

## Resources

- `rea-plus://capabilities-safety` — name: `capabilities-safety` — mimeType: `application/json` — Statik yetenek ve guvenlik kurallari ozeti (salt-okunur).
- `rea-plus://server-info` — name: `server-info` — mimeType: `application/json` — Statik sunucu kimligi ve yuzey ozeti (salt-okunur).

## Prompts

- `android-triage` — arguments: `focus` (optional), `path` (required) — jadx-based static triage flow for an APK (side-effect-free prompt).
- `binary-diff` — arguments: `eski` (required), `focus` (optional), `yeni` (required) — Function diff and patch-review flow between two versions (side-effect-free prompt).
- `dotnet-malware-triage` — arguments: `focus` (optional), `path` (required) — Static malware-triage flow for a .NET sample (side-effect-free prompt).
- `elf-linux-triage` — arguments: `focus` (optional), `path` (required) — Static layout -> symbol -> gadget triage flow for an ELF target (side-effect-free prompt).
- `evidence-report` — arguments: `focus` (optional), `path` (required) — Flow that turns an evidence bundle into a verified report (side-effect-free prompt).
- `packer-triage` — arguments: `focus` (optional), `path` (required) — Sequential, static-first rea flow for packer/protection detection (side-effect-free prompt).
- `pe-crash-triage` — arguments: `focus` (optional), `path` (required) — Triage -> static -> crash -> behavior flow for a PE target (side-effect-free prompt).

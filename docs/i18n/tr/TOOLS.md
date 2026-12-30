# ReaPlus Araç Referansı

> Bu dosya Türkçe site için elle tutulan çeviridir; kaynak
> `docs/TOOLS.md` (üretilmiş İngilizce referans) ve `docs/i18n/en/TOOLS.md`.
> Yüzey değişince bu kopya elle güncellenir; üretici İngilizce `docs/TOOLS.md`
> yazar. Sayılar gerçek koşudan gelir:
> `npm run build && node scripts/generate-tool-reference.mjs --check`

## Özet

- Sunucu: `rea-plus` 0.26.0
- Toplam araç: 296
- Toplam resource: 2
- Toplam prompt: 7
- outputSchema taşıyan araç: 293
- annotations taşıyan araç: 296

## Araçlar

### `close_target`

Release the binary target (and its radare2 process) held by a session.

- Girdi alanları:
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: closed, session_id)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_attach`

Attach by pid, or, on a frida session, connect to a listening Frida Gadget (gadget host:port) or a running mobile package on USB (usb + package). The target keeps running after debug_close.

- Girdi alanları:
  - `auto_analyze` (boolean, opsiyonel) — Run x64dbg auto-analysis after attaching (slower).
  - `break_on_entry` (boolean, opsiyonel) — Pause the debuggee right after attaching.
  - `gadget` (string, opsiyonel) — Frida Gadget listen address host:port. For targets that cannot be attached by pid.
  - `package` (string, opsiyonel) — Process or mobile package name. Defaults to Gadget. Required with usb.
  - `pid` (integer, opsiyonel) — Live process id. Required unless gadget or usb is set.
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
  - `usb` (boolean, opsiyonel) — Use the USB Frida device (phone or tablet) instead of a host:port Gadget.
- outputSchema: var (alanlar: architecture, attached, engine, entry_point, mode, module_base, module_entry, path, pid, session_id)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_breakpoint`

Set, remove, or list breakpoints. Address may be hex, a number, or an x64dbg expression.

- Girdi alanları:
  - `action` (enum, opsiyonel)
  - `address` (string | number, opsiyonel) — Required for set/remove; ignored for list.
  - `condition` (string, opsiyonel) — Break condition expression (set only).
  - `log_text` (string, opsiyonel) — Log text on hit (set only).
  - `name` (string, opsiyonel) — Breakpoint name (set only).
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
  - `type` (enum, opsiyonel)
- outputSchema: var
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_callstack`

Read the current thread's call stack (address, module, function per frame).

- Girdi alanları:
  - `max_frames` (integer, opsiyonel) — Max frames returned (default 50).
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: frames, session_id, threadId)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `debug_close`

Tear down the hidden x64dbg process held by a session. Launched targets are stopped; attached targets are detached and left running.

- Girdi alanları:
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: closed, session_id)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_code`

Live code: disassemble at an address (default: the stopped instruction pointer), assemble one instruction, or run until an address. Requires confirm:true.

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

Resume the debuggee until the next breakpoint, single-step, or exit. The stop posts an event (debug.breakpoint_hit / debug.exited / debug.paused) retrievable via events_pull.

- Girdi alanları:
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: address, reason, session_id)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_memory`

Live process memory: read, search, or dump. Requires confirm:true. Without it the call returns confirmation_required and does not touch the debuggee.

- Girdi alanları:
  - `action` (enum, zorunlu)
  - `address` (string | number, opsiyonel) — Read/dump address.
  - `confirm` (boolean, opsiyonel) — Must be true or the tool returns confirmation_required and does not touch the debuggee.
  - `length` (integer, opsiyonel) — Search length in bytes (default 4096, or the main module).
  - `max_results` (integer, opsiyonel)
  - `pattern` (string, opsiyonel) — Search pattern. Hex bytes, or ascii when search_type is ascii.
  - `search_type` (enum, opsiyonel)
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
  - `size` (integer, opsiyonel) — Byte count for read (default 64) or dump (default 256).
  - `start_address` (string | number, opsiyonel) — Address as hex ("0x140001000"), decimal, or an engine expression ("cip").
- outputSchema: var
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `debug_open`

Open a PE target for live debugging on this session's debug engine. Auto-detects x86/x64 and leaves the debuggee paused. x64dbg breaks on entry; cdb stops at the initial loader breakpoint and reports the PE entry.

- Girdi alanları:
  - `auto_analyze` (boolean, opsiyonel) — Run x64dbg auto-analysis after loading (slower).
  - `break_on_entry` (boolean, opsiyonel) — Stop at the entry point after loading.
  - `command_line_args` (string, opsiyonel) — Command line arguments for the debuggee.
  - `path` (string, zorunlu) — Filesystem path of the PE binary to debug.
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: architecture, attached, engine, entry_point, mode, module_base, module_entry, opened, path, pid, session_id)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_pause`

Asynchronously break a running debuggee. Idempotent when already paused.

- Girdi alanları:
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: address, reason, session_id)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_plugin`

x64dbg Scylla and ScyllaHide. status reports files on disk. dump and hide do not open a window: a missing headless plugin returns engine_unavailable with the plugins path. Requires confirm:true. cdb and frida return capability_unsupported.

- Girdi alanları:
  - `action` (enum, zorunlu)
  - `confirm` (boolean, opsiyonel) — Must be true or the tool returns confirmation_required and does not touch the debuggee.
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `debug_registers`

Read debuggee registers (general + flags; segment/debug optionally).

- Girdi alanları:
  - `include_debug` (boolean, opsiyonel) — Include debug registers.
  - `include_segment` (boolean, opsiyonel) — Include segment registers.
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: debug, flags, general, segment, session_id)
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
- outputSchema: var (alanlar: address, disassembly, function, kind, module, registers, session_id)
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

Checkpoint snapshot, the checkpoint timeline, and rewind of one checkpoint. A checkpoint is the active thread's registers, the thread list, and one memory window. Requires confirm:true.

- Girdi alanları:
  - `action` (enum, zorunlu)
  - `checkpoint_id` (string, opsiyonel)
  - `confirm` (boolean, opsiyonel) — Must be true or the tool returns confirmation_required and does not touch the debuggee.
  - `memory_size` (integer, opsiyonel) — Bytes captured at the instruction pointer (default 64).
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `disassemble`

Disassemble instructions at an address (linear, `count` ops) or a whole function. Defaults to the entry function.

- Girdi alanları:
  - `address` (string | number, opsiyonel) — Target address as hex ("0x400200"), decimal, or flag name ("entry0").
  - `count` (integer, opsiyonel) — Ops for address mode (default 32).
  - `function` (string, opsiyonel) — Function name or address, e.g. "entry0".
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: count, location, ops, session_id, text)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `dump`

Read raw bytes at an address as hexdump text or a JSON byte array.

- Girdi alanları:
  - `address` (string | number, zorunlu) — Target address as hex ("0x400200"), decimal, or flag name ("entry0").
  - `format` (enum, opsiyonel)
  - `length` (integer, opsiyonel) — Bytes to read (default 128).
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: address, bytes, format, length, session_id, text)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `events_pull`

Pull events stored for one application session since a sequence number. This does not subscribe to push notifications.

- Girdi alanları:
  - `after` (integer, opsiyonel) — Return events with seq greater than this.
  - `limit` (integer, opsiyonel)
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: events, retainedFrom, session_id)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `explain`

Short Turkish explanation of an assembly window: what the region does, where it jumps, and which calls notify the user or the system. Pass instructions already disassembled, or a session_id. A live debug session is read only when confirm is true. Call this when the user asks what the assembly means.

- Girdi alanları:
  - `address` (string | number, opsiyonel) — Address to disassemble when instructions are omitted.
  - `confirm` (boolean, opsiyonel) — Required only when explain itself disassembles a live debug session. Pasted instructions skip this.
  - `count` (integer, opsiyonel) — How many instructions to read (default 16).
  - `instructions` (object[], opsiyonel) — Already fetched ops. When set, the debugger is not called.
  - `session_id` (string, opsiyonel) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: atlamalar, bildirimler, cagrilar, dil, gosterilen, kaynak, komut_sayisi, ozet, satirlar)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `get_cfg`

Control-flow graph of a function as JSON and/or Graphviz DOT. Defaults to the entry function.

- Girdi alanları:
  - `address` (string | number, opsiyonel) — Target address as hex ("0x400200"), decimal, or flag name ("entry0").
  - `format` (enum, opsiyonel)
  - `function` (string, opsiyonel) — Function name or address, e.g. "entry0".
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: dot, function, json, location, session_id)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `health`

Report bridge liveness. Does not touch a debugger engine.

- Girdi alanları: yok
- outputSchema: var (alanlar: name, protocol, sessions, status)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `open_target`

Open a binary target for static analysis in a radare2 session. Only mode 'static' is supported; anything else is a capability error. Requires r2 on PATH.

- Girdi alanları:
  - `mode` (string, opsiyonel) — Analysis mode. Only "static" is supported.
  - `path` (string, zorunlu) — Filesystem path of the binary to analyze.
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: engine, mode, opened, path, session_id)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `prerequisites`

Check the programs Conduit uses (radare2, x64dbg, cdb, Python, Frida, Graphviz, ScyllaHide). Missing ones include a download URL and where to put the files. The bridge does not download them. Call this when a tool is missing or before choosing an engine.

- Girdi alanları: yok
- outputSchema: var (alanlar: araclar, ozet)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=true, readOnlyHint=true)

### `reaplus_adb_devices`

Bağlı cihaz listesi.

- Girdi alanları: yok
- outputSchema: var (alanlar: arac, cihazlar, ok)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_install`

APK cihaza kurulum.

- Girdi alanları:
  - `apk_path` (string, zorunlu)
  - `seri` (string, opsiyonel)
- outputSchema: var (alanlar: apk, arac, ok, sonuc)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_logcat`

Cihaz logcat dökümü.

- Girdi alanları:
  - `seri` (string, opsiyonel)
- outputSchema: var (alanlar: arac, ok, satirlar, toplam_satir)
- annotations: var (openWorldHint=true, readOnlyHint=false)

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

Yüklü paket listesi.

- Girdi alanları:
  - `filtre` (string, opsiyonel)
  - `seri` (string, opsiyonel)
- outputSchema: var (alanlar: arac, ok, paketler)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_pull`

adb pull ile yerel bir dosyaya çek (REA_ADB_BIN veya PATH üzerindeki adb).

- Girdi alanları:
  - `out` (string, zorunlu)
  - `remote` (string, zorunlu)
  - `seri` (string, opsiyonel)
- outputSchema: var (alanlar: `arac`, `bayt`, `cikis`, `ok`, `uzak`, `yerel`)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_screencap`

Cihaz ekran görüntüsü.

- Girdi alanları:
  - `out` (string, zorunlu)
  - `seri` (string, opsiyonel)
- outputSchema: var (alanlar: arac, bayt, ok, yol)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_afl_fuzz`

REA_AFL_BIN --version çalıştır ve afl-fuzz++ sürümü ile execs_done satırını ayrıştır. Fuzz kampanyası başlatmaz ve hedef geçmez. İkili yoksa veya execs_done satırı yoksa capability_unsupported.

- Girdi alanları: yok
- outputSchema: var (alanlar: `arac`, `execs_done`, `ok`, `version`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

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


### `reaplus_android_dinamik_recete`

Android dinamik analiz reçetesi üretimi.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, ok, recete)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_jni`

Extract static JNI bindings from native source text (offline).

- Input fields:
  - `dosya` (string, optional)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `text` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)


### `reaplus_android_recete_dogrula`

Reçete kuru-doğrulaması.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: adim_sayisi, arac, ok)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_angr_explore`

REA_ANGR_BIN (veya PATH üzerindeki python) komutunu `<bin> --explore <path>` olarak çalıştır ve tek JSON satırını {ok,paths,constraints} ayrıştır. İkili yoksa, stdout JSON değilse veya çıkış sıfır değilse capability_unsupported. Yol sayısı uydurmaz.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `constraints`, `ok`, `paths`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_aot_detect`

NativeAOT sinyali.

- Girdi alanları:
  - `b64dosya` (string, zorunlu)
  - `metin` (string, opsiyonel)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_aot_objc`

ObjC dispatch izleri.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_aot_profile`

AOT profili.

- Girdi alanları:
  - `b64dosya` (string, zorunlu)
  - `metin` (string, opsiyonel)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_aot_swift`

Swift dispatch izleri.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apk_splits`

Bir dizindeki split APK rollerini ve zip girdi sayılarını oku. apktool çalıştırmaz.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `apkler`, `arac`, `dizin`, `ok`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apktool_build`

Decode dizinden APK rebuild.

- Girdi alanları:
  - `dir` (string, zorunlu)
  - `out` (string, zorunlu)
- outputSchema: var (alanlar: arac, ciktiApk, ok, proje)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_caps`

apktool yetenek yoklaması.

- Girdi alanları: yok
- outputSchema: var (alanlar: aapt2, aapt2Tamam, apktool, arac, ok)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_decode`

APK decode (resource).

- Girdi alanları:
  - `apk_path` (string, zorunlu)
  - `out` (string, zorunlu)
- outputSchema: var (alanlar: apk, arac, ciktiDir, ok)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_framework`

Framework APK kurulumu.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: apk, arac, ok)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_info`

apktool+aapt2 sürümleri.

- Girdi alanları: yok
- outputSchema: var (alanlar: arac, ok, surum)
- annotations: var (openWorldHint=true, readOnlyHint=false)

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

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apple_macho`

Mach-O sihir + dyld listesi.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apple_plist`

Info.plist anahtar okuma.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_auditlog_inspect`

Inspect an auditd text log offline: record count, types and timestamps.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `dosya`, `ok`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)


### `reaplus_beam_inspect`

Inspect an Erlang BEAM file offline: FOR1/BEAM chunk table with truncation flag.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `dosya`, `ok`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)


### `reaplus_behavior_full`

Tek çağrıda davranış raporu.

- Girdi alanları:
  - `api` (string, zorunlu)
  - `net` (string, opsiyonel)
- outputSchema: var (alanlar: bulgular, cizelge, ok, ozet, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_behavior_timeline`

Olay çizelgesi + özet.

- Girdi alanları:
  - `olaylar` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_best_motor`

Hedef tip için en iyi motor (skor).

- Girdi alanları:
  - `adaylar` (string[], zorunlu)
  - `tip` (string, zorunlu)
- outputSchema: yok
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_bindiff_fonksiyonlar`

Binary fonksiyon listesi (ad/adres + hash).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, bicim, dosya, fonksiyonlar, istatistik, ok, sayi, sembollu)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_bindiff_karsilastir`

İki sürüm arası fonksiyon farkı.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: arac, aynen, cikarilan, degisen, eklenen, eski, istatistik, ok, ozet, yeni)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_browser_caps`

Browser yetenek yoklaması.

- Girdi alanları: yok
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_click`

Tıklama + sonrası durum.

- Girdi alanları:
  - `selector` (string, zorunlu)
  - `url` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_compare`

Compare two offline HAR captures by method+URL.

- Input fields:
  - `a` (string, required)
  - `b` (string, required)
  - `limit` (integer, optional)
  - `offset` (integer, optional)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)


### `reaplus_browser_har_import`

HAR içe aktarma.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_nav`

Sayfa açma + başlık.

- Girdi alanları:
  - `url` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_scenario`

Senaryo kaydı.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_shot`

Tam sayfa ekran görüntüsü.

- Girdi alanları:
  - `out` (string, zorunlu)
  - `url` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_targets`

List CDP targets from the configured endpoint (no browser launch).

- Input fields: none
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (openWorldHint=true, readOnlyHint=false)


### `reaplus_config_suggest`

Bulunan araçlara MCP config snippet.

- Girdi alanları:
  - `bulunan` (string[], zorunlu)
- outputSchema: var (alanlar: snippet)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_console_yakala`

Konsol mesajları.

- Girdi alanları:
  - `url` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_coverage`

Kapsama oranı.

- Girdi alanları:
  - `incelenen` (integer, zorunlu)
  - `toplam` (integer, zorunlu)
- outputSchema: var (alanlar: arac, kalan, ok, oran)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_append`

Crash olayı ekleme.

- Girdi alanları:
  - `olay` (string, zorunlu)
  - `olaylar` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_hint`

Crash ipucu.

- Girdi alanları:
  - `olaylar` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_kayit_parse`

Crash notu parse.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: arac, ok, registerlar, sinyal, threadSayisi, threadler)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_ozet`

Crash özeti.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: arac, ilkFrame, ok, registerSayisi, sinyal, threadSayisi)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_timeline`

Crash timeline.

- Girdi alanları:
  - `olaylar` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_cutter_caps`

Cutter/rizin yetenek yoklaması.

- Girdi alanları: yok
- outputSchema: var (alanlar: arac, ok, pdc, surum)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_decompile`

Cutter sözde-derleme.

- Girdi alanları:
  - `addr` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: addr, arac, hedef, kaynak, kod, not, ok)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_disasm`

Cutter/rizin disassembly.

- Girdi alanları:
  - `addr` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: addr, arac, hedef, ok, ops)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_funcs`

Cutter/rizin fonksiyon listesi.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, fonksiyonlar, hedef, ok)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_strings`

Cutter/rizin string listesi.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, hedef, ok, strings)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_xrefs`

Cutter/rizin xref listesi.

- Girdi alanları:
  - `addr` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: addr, arac, hedef, ok, xrefs)
- annotations: var (openWorldHint=true, readOnlyHint=false)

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

Fonksiyon eşleme (JSON diziler).

- Girdi alanları:
  - `a` (string, zorunlu)
  - `b` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_diff_summary`

Eklenen/silinen özeti.

- Girdi alanları:
  - `a` (string, zorunlu)
  - `b` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dos_com`

COM tespiti.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dos_int21`

INT21 çağrı taraması.

- Girdi alanları:
  - `b64` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dos_mz`

MZ başlık kontrolü.

- Girdi alanları:
  - `b64` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dos_psp`

PSP struct parse.

- Girdi alanları:
  - `b64` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dosya_izi`

API olaylarından dosya yazma/okuma.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dotnet_cil`

CIL method dökümü (dnfile).

- Girdi alanları:
  - `filtre` (string, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, assembly, dosya, filtre, method_sayisi, methods, not, ok)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_dotnet_metadata`

Assembly metadata okuma.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, clr, dosya, not, ok, okuyucu)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_dwarf_ozet`

ELF DWARF özeti.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, dosya, fonksiyonAdlari, ok, subprogramSayisi, unitSayisi)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_electron_fuses`

Fuse sentinel sonrasındaki Electron fuse wire baytlarını oku. Electron başlatmaz.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `dosya`, `fuses`, `ok`, `surum`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_electron_ipc`

Extract static IPC channels from Electron source text (offline, no execution).

- Input fields:
  - `dosya` (string, optional)
  - `text` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)


### `reaplus_electron_window`

BrowserWindow kurucu seçenek anahtarlarını sınıfla. Pencere açmaz.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `bilinen`, `bilinmeyen`, `calisiyor`, `ok`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evidence_bundle`

Kanıt paketi derleme.

- Girdi alanları:
  - `ogeler` (string, zorunlu)
  - `sakli` (string, zorunlu)
- outputSchema: var (alanlar: digest, items, retained, tools_sha256)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evidence_verify`

Kanıt paketi doğrulama.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: ok)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evm_disasm`

EVM bytecode disassembly (offline).

- Girdi alanları:
  - `hex` (string, zorunlu)
- outputSchema: var (alanlar: arac, detay, ok, ozet)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evm_selector`

EVM 4-byte selector (keccak, offline).

- Girdi alanları:
  - `sig` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evm_selectors`

EVM seçici adayları.

- Girdi alanları:
  - `hex` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evm_stats`

EVM opcode istatistiği.

- Girdi alanları:
  - `hex` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_fallback`

Birincil yoksa yedek zincir.

- Girdi alanları:
  - `birincil` (string, zorunlu)
  - `mevcut` (string[], zorunlu)
- outputSchema: yok
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_firmware_caps`

Firmware yetenek yoklaması.

- Girdi alanları: yok
- outputSchema: var (alanlar: ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_firmware_extract`

Firmware çıkarma.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: ok, summary, tool)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_firmware_handoff`

Firmware handoff notu.

- Girdi alanları:
  - `neden` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: handoff, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_aot_header`

Dart AOT f5 snapshot header (magic/version/simulator, bounded).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)


### `reaplus_flutter_blutter`

Blutter ile Dart analizi (yoksa dürüst hata).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: izler, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_payload`

Flutter payload izleri.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: izler, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_scan`

Flutter/Dart izi tarama.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: buildId, dartMi, motor, ok, summary, tool, tur)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_snapshot`

Flutter AOT snapshot bilgisi (Dart magic + sürüm).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: dartMi, dartSurumu, izolasyon, magic, ok, summary, tool, tur)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_frida_api`

API tracer (isim+args+retval).

- Girdi alanları:
  - `desen` (string, opsiyonel)
  - `pid` (integer, zorunlu)
- outputSchema: var (alanlar: arac, cagrilar, ok, pid, sayi)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_cond`

Koşullu breakpoint.

- Girdi alanları:
  - `adres` (string, zorunlu)
  - `kosul` (string, zorunlu)
  - `pid` (integer, zorunlu)
- outputSchema: var (alanlar: adres, arac, hitSayisi, ok, pid, tuttu)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_pause`

Hedef süreç duraklatma (NtSuspend).

- Girdi alanları:
  - `pid` (integer, zorunlu)
- outputSchema: var (alanlar: arac, durum, ok, pid)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_resume`

Duraklatılmış süreci devam ettirme.

- Girdi alanları:
  - `pid` (integer, zorunlu)
- outputSchema: var (alanlar: arac, durum, ok, pid)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_stalker`

Stalker çağrı izleme.

- Girdi alanları:
  - `pid` (integer, zorunlu)
  - `sure_ms` (integer, opsiyonel)
- outputSchema: var (alanlar: arac, cagrilar, ok, pid, sayi)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_step`

Sonraki-komut emülasyonu.

- Girdi alanları:
  - `adres` (string, opsiyonel)
  - `pid` (integer, zorunlu)
- outputSchema: var (alanlar: adres, arac, ok, pid, sonraki, vurdu)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_fs_diff`

Snapshot diff.

- Girdi alanları:
  - `once` (string, zorunlu)
  - `sonra` (string, zorunlu)
- outputSchema: var (alanlar: kayıt, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_fs_snapshot`

Dizin snapshot.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: kayıt, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_fwimage_inspect`

Inspect firmware image headers offline (UBI EC/VID, DTBO, Image4 DER header-only).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `dosya`, `ok`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)


### `reaplus_ghidra_analyze`

Ghidra headless import+analiz.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, hedef, log, ok)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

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

Ghidra sözde-kod.

- Girdi alanları:
  - `addr` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: addr, arac, hedef, kod, ok)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_define_type`

Define a struct/typedef/function type in the ephemeral Ghidra project from JSON spec.

- Input fields:
  - `path` (string, required)
  - `spec` (string, required)
- outputSchema: present (fields: `arac`, `hedef`, `ok`, `sonuc`)
- annotations: present (destructiveHint=true, openWorldHint=true, readOnlyHint=false)


### `reaplus_ghidra_disasm`

Ghidra disassembly.

- Girdi alanları:
  - `addr` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: addr, arac, hedef, kod, ok, sayi, talimatlar)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_funcs`

Ghidra fonksiyon listesi.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, fonksiyonlar, hedef, ok)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_strings`

Ghidra string listesi.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, hedef, ok, strings)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_trace`

Snapshot -> Ghidra Trace import.

- Girdi alanları:
  - `kayit` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, hedef, ok, sonuc)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_vt`

İki binary fonksiyon diff (version tracking).

- Girdi alanları:
  - `eski` (string, zorunlu)
  - `yeni` (string, zorunlu)
- outputSchema: var (alanlar: arac, degisen, eklenen, eski, ok, ozet, silinen, yeni)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_xrefs`

Ghidra xref listesi.

- Girdi alanları:
  - `addr` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: addr, arac, hedef, ok, xrefs)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_go_buildinfo`

Go build-id + modül bağımlılıkları.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_go_funclines`

Go fonksiyon + dosya:satır eşlemesi.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_go_goresym`

GoReSym analizi (yoksa dürüst hata).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_go_module`

Go modül bilgisi.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_go_version`

Go sürüm izi.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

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

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, dosya, dosyalar, ok, sayi)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_hap_manifest`

HAP manifest (bundle/version).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, bundleName, dosya, kaynak, ok, version)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_hopper_istek`

Hopper istek dosyası üretimi.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: adresler, arac, hedef, hopper, istekDosyasi, ok)
- annotations: var (destructiveHint=true, readOnlyHint=false)

### `reaplus_hopper_tara`

Dosyada string/regex tarama.

- Girdi alanları:
  - `desen` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, desen, eslesmeler, hedef, ok, regex, sayi)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ida_flirt`

String-tabanlı derleyici/kütüphane tahmini (gerçek FLIRT imzası değil; IDA kuruluysa doğrulama için reaplus_ida_idb çıktısını IDA'da imza uygulayarak kullanın).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, eslesmeler, guven, hedef, idaMevcut, kutuphane, method, not, ok, sayi, surumler)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ida_hexrays_caps`

Probe Hex-Rays IDA headless MCP readiness (protocol: hexrays).

- Input fields: none
- outputSchema: present (fields: `arac`, `kurulu`, `neden`, `ok`, `protocol`, `yol`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)


### `reaplus_ida_idb`

IDB batch üretimi (idat).

- Girdi alanları:
  - `out` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, hedef, idat, idb, ok)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_il2cpp_dump`

Il2CppDumper ile döküm (yoksa dürüst hata).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, cikti, dosya, dosyaSayisi, log, ok, ozet)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_il2cpp_metadata`

IL2CPP global-metadata sınıf/metod sayımı.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, assemblySayisi, dosya, goruntuSayisi, metodSayisi, not, ok, ozet, sinifSayisi, surum)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_il2cpp_methods`

IL2CPP method imzaları (sınırlıysa dürüst işaret).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, dosya, imzaSayisi, imzalar, metodSayisi, not, ok, sinirli, surum)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ilspy_decompile`

.NET C# decompile.

- Girdi alanları:
  - `out` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, ciktiDir, cs_sayisi, dosya, not, ok)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_investigate`

Otomatik soruşturma planı (sniff+skor+yedek).

- Girdi alanları:
  - `path` (string, zorunlu)
  - `soru` (string, opsiyonel)
- outputSchema: var (alanlar: arac, motor, ok, plan, skor, tip, yedekler)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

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

APK sınıf listesi.

- Girdi alanları:
  - `apk_path` (string, zorunlu)
- outputSchema: var (alanlar: arac, ok, siniflar, toplam_sinif)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_jadx_decompile`

APK tek sınıf decompile.

- Girdi alanları:
  - `apk_path` (string, zorunlu)
  - `out` (string, zorunlu)
  - `sinif` (string, zorunlu)
- outputSchema: var (alanlar: arac, bayt, ciktiDir, dosya, ok, sinif)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_jadx_full`

APK tam decompile.

- Girdi alanları:
  - `apk_path` (string, zorunlu)
  - `out` (string, zorunlu)
- outputSchema: var (alanlar: arac, ciktiDir, java_dosya_sayisi, ok)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_jadx_manifest`

APK manifest özeti.

- Girdi alanları:
  - `apk_path` (string, zorunlu)
- outputSchema: var (alanlar: aktiviteler, apk, arac, izinler, ok, paket)
- annotations: var (openWorldHint=true, readOnlyHint=false)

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

Decompile çıktıda method listesi.

- Girdi alanları:
  - `dir` (string, zorunlu)
- outputSchema: var (alanlar: arac, methodlar, ok)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jadx_read`

Decompile sınıf okuma (400 satır).

- Girdi alanları:
  - `dir` (string, zorunlu)
  - `sinif` (string, zorunlu)
- outputSchema: var (alanlar: arac, dosya, ok, satirlar, toplam_satir)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jadx_xrefs`

Decompile çıktıda terim arama.

- Girdi alanları:
  - `dir` (string, zorunlu)
  - `terim` (string, zorunlu)
- outputSchema: var (alanlar: arac, kayitlar, ok)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jeb_sorgu`

JEB MCP sorgusu.

- Girdi alanları:
  - `govde` (string, opsiyonel)
  - `url` (string, zorunlu)
  - `yontem` (string, zorunlu)
- outputSchema: var (alanlar: arac, durum, govde, ok, url, yontem)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_jeb_units`

List JEB units from a bridge script output file (bounded paging).

- Input fields:
  - `limit` (integer, optional)
  - `offset` (integer, optional)
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)


### `reaplus_js_bundle`

Bundle özeti.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_export_shape`

Export şekli.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_require`

Require/import grafı.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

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

Source-map çözümleme.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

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


### `reaplus_lldb_script`

REA_LLDB_BIN --version çalıştır ve `stop reason = …` satırını ayrıştır. Bağlanmaz ve canlı hata ayıklama oturumu açmaz. İkili yoksa veya stop reason yoksa capability_unsupported.

- Girdi alanları: yok
- outputSchema: var (alanlar: `arac`, `ok`, `stop_reason`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_classdump`

class-dump çıktısı (yoksa dürüst hata).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_function_starts`

Decode LC_FUNCTION_STARTS ULEB128 addresses (thin or first FAT slice).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `ok`, `summary`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)


### `reaplus_macho_info`

Mach-O başlık (mimari + dosya tipi).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_loads`

Mach-O load komutları (segment/dylib).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_objc`

ObjC sınıf/kategori listesi (saf okuma).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_otool`

otool çıktısı (yoksa dürüst hata).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_managed_compare`

Managed üye diff.

- Girdi alanları:
  - `a` (string, zorunlu)
  - `b` (string, zorunlu)
- outputSchema: var (alanlar: arac, detay, ok, ozet)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_managed_import`

Reconstruction kaydı.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, detay, ok, ozet)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_managed_verify`

Native bağımlılık doğrulama.

- Girdi alanları:
  - `beklenen` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, detay, ok, ozet)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mips_funcs`

MIPS fonksiyon ön-tarama.

- Girdi alanları:
  - `b64` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mips_psp_profile`

MIPS/PSP profili.

- Girdi alanları:
  - `b64` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_missing_reason`

Eksik araç + kur komutu.

- Girdi alanları:
  - `eksik` (string, zorunlu)
  - `platform` (string, opsiyonel)
- outputSchema: var (alanlar: alternatif, eksik, kur, neden)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_net_capture`

Yerel ağ yakalama (HAR).

- Girdi alanları:
  - `url` (string, zorunlu)
- outputSchema: var (alanlar: kayıt, ok, summary, tool)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_obligation_advance`

Halka ilerletme.

- Girdi alanları:
  - `bulgu` (string, zorunlu)
  - `defter` (string, zorunlu)
  - `kod` (string, zorunlu)
- outputSchema: var (alanlar: links)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_obligation_close`

Defter mühürleme.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: kapatıldı, links)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_obligation_ledger`

Defter kurma.

- Girdi alanları:
  - `bulgular` (string[], zorunlu)
  - `evidence_digest` (string, zorunlu)
  - `tools_sha256` (string, zorunlu)
- outputSchema: var (alanlar: evidence_digest, kapatıldı, ledger_id, links, tools_sha256)
- annotations: var (destructiveHint=false, idempotentHint=false, openWorldHint=false, readOnlyHint=true)

### `reaplus_obligation_summary`

Ledger state counts, coverage and open findings.

- Input fields:
  - `text` (string, required)
- outputSchema: present (fields: `acik_bulgular`, `coverage_percent`, `durumlar`, `kapatildi`, `total`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)


### `reaplus_obligation_verify`

Zincir doğrulama.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: eksik, ok)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_oci_inspect`

Inspect an OCI image layout offline: layout version, index manifests and blob digest verification. Does not pull.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `dosya`, `ok`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)


### `reaplus_pcap_oku`

PCAP akış birleştirme + keylog TLS çözme.

- Girdi alanları:
  - `keylog` (string, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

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


### `reaplus_pdb_indir`

PE debug dizinindeki CodeView RSDS kaydından Microsoft symbol server'dan PDB indirme + bütünlük + önbellek.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, cache, dosya, guid, ok, pdb, url, yas, yol)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_pdb_yolu`

PE debug dizininden PDB yolu.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, dosya, guid, ok, pdb, yas)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_imports`

PE import listesi.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, dlls, dosya, fonksiyonlar, not, ok, sayi)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_info`

PE başlık bilgisi.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, bit, dosya, entry, entry_hex, machine, machine_hex, ok, section_sayisi)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_overlay`

PE overlay size, certificate table and load-config summary (offline, bounded).

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `arac`, `details`, `dosya`, `ok`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)


### `reaplus_pe_sections`

PE section tablosu.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, bolumler, dosya, ok, sayi)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pkg_inspect`

Inspect a macOS flat .pkg (xar) offline: header and bounded TOC member list. Does not extract or install.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `dosya`, `ok`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)


### `reaplus_process_caps`

Süreç yetenek yoklaması.

- Girdi alanları: yok
- outputSchema: var (alanlar: kayıt, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_process_compare`

Pipe/PTY karşılaştırma.

- Girdi alanları:
  - `cmd` (string, zorunlu)
- outputSchema: yok
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_process_run`

Süreç koşusu kaydı.

- Girdi alanları:
  - `cmd` (string, zorunlu)
- outputSchema: var (alanlar: kayıt, ok, summary, tool)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_pwn_elf_layout`

ELF layout + mitigation.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: yok
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pwn_gadgets`

Gadget ipucu.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pyc_inspect`

Inspect a CPython .pyc header offline: magic, flags, timestamp or hash fields.

- Input fields:
  - `path` (string, required)
- outputSchema: present (fields: `details`, `dosya`, `ok`, `tool`)
- annotations: present (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)


### `reaplus_r2_callgraph`

r2 fonksiyon çağrı grafı.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, fonksiyonlar, hedef, ok)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_r2_debug`

r2 toplu debug (bp+regs).

- Girdi alanları:
  - `addr` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, bpAddr, cikti, hedef, not, ok)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_r2_esil`

r2 ESIL emülasyon regs.

- Girdi alanları:
  - `addr` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: addr, adim, arac, hedef, ok, regs)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_readiness`

Reconstruction hazırlık skoru.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: arac, eksik, ok, seviye, skor)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_recon_funcs`

Pseudo-code fonksiyon listesi.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_recon_harness`

C harness iskeleti.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_recon_tag`

Vaka etiketi.

- Girdi alanları: yok
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_registry_izi`

API olaylarından registry yazma.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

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


### `reaplus_scan_repo`

Repo taraması (tip+plan).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_scan_repo_paralel`

Paralel repo taraması (4'lü havuz, iptalli).

- Girdi alanları:
  - `eszamanlilik` (integer, opsiyonel)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: details, iptalEdildi, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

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

Dosya tip + motor önerisi (magic-byte).

- Girdi alanları:
  - `b64dosya` (string, zorunlu)
- outputSchema: var (alanlar: motor, tip)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_sqlite_snapshot`

Bir veritabanı dosyasından SQLite başlığını ve şema tablo adlarını oku.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: `arac`, `dosya`, `ok`, `sayfaBoyutu`, `tablolar`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_storage_dump`

Cookies + localStorage.

- Girdi alanları:
  - `url` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_ttd_info`

REA_TTD_BIN --version çalıştır ve ModuleCount değerini ayrıştır. Time-travel oturumu açmaz. İkili yoksa veya ModuleCount yoksa capability_unsupported.

- Girdi alanları: yok
- outputSchema: var (alanlar: `arac`, `module_count`, `ok`)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_typedef_oner`

Argüman adı önerisi + yayılım.

- Girdi alanları:
  - `text` (string, zorunlu)
- outputSchema: var (alanlar: arac, ok, oneriler, sayi)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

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

Bilinmeyen packer rehberli akışı.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: adimlar, arac, karar, ok)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_unpack_try`

Otomatik unpack yönlendirme.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: sonuc, yontem)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_upx_info`

UPX sıkışık mı bilgisi.

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, cikti, dosya, not, ok, sikisik)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_upx_unpack`

UPX açma.

- Girdi alanları:
  - `out` (string, zorunlu)
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, cikti, dosya, log, ok)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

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

WASM/WAT çözümleme (wabt).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `reaplus_wasm_exports`

WAT export listesi (offline).

- Girdi alanları:
  - `wat` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_wasm_imports`

WASM import listesi.

- Girdi alanları:
  - `b64` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_wasm_sections`

WASM section tablosu.

- Girdi alanları:
  - `b64` (string, zorunlu)
- outputSchema: var (alanlar: details, ok, summary, tool)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_wasm_validate`

WASM doğrulama (wasm-validate).

- Girdi alanları:
  - `path` (string, zorunlu)
- outputSchema: var (alanlar: arac, detay, ok, ozet)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `session_close`

Drop an application session and its event buffer.

- Girdi alanları:
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: closed, session_id)
- annotations: var (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `session_list`

List application sessions held in this process.

- Girdi alanları: yok
- outputSchema: var (alanlar: sessions)
- annotations: var (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `session_open`

Open an application session for an engine. Returns session_id for later tool arguments.

- Girdi alanları:
  - `engine` (enum, zorunlu)
- outputSchema: var (alanlar: createdAt, engine, session_id)
- annotations: var (destructiveHint=false, idempotentHint=false, openWorldHint=false, readOnlyHint=false)

### `static_info`

Report radare2 static-engine capabilities, r2 availability, and the open target (if any).

- Girdi alanları:
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: capabilities, engine, r2, session_id, target)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `strings`

Strings found in the binary (address, section, length, text).

- Girdi alanları:
  - `limit` (integer, opsiyonel) — Max strings returned (default 200).
  - `min_length` (integer, opsiyonel) — Keep strings with length >= this (default 0).
  - `offset` (integer, opsiyonel) — Skip this many matches (default 0).
  - `section` (string, opsiyonel) — Only strings from this section, e.g. ".rodata".
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: offset, session_id, strings, total)
- annotations: var (openWorldHint=true, readOnlyHint=false)

### `xrefs`

Cross-references to and/or from an address (code and data).

- Girdi alanları:
  - `address` (string | number, zorunlu) — Target address as hex ("0x400200"), decimal, or flag name ("entry0").
  - `direction` (enum, opsiyonel)
  - `session_id` (string, zorunlu) — Application session id. Not an MCP protocol session.
- outputSchema: var (alanlar: address, from, session_id, to)
- annotations: var (openWorldHint=true, readOnlyHint=false)

## Resources

- `rea-plus://capabilities-safety` — ad: `capabilities-safety` — mimeType: `application/json` — Statik yetenek ve guvenlik kurallari ozeti (salt-okunur).
- `rea-plus://server-info` — ad: `server-info` — mimeType: `application/json` — Statik sunucu kimligi ve yuzey ozeti (salt-okunur).

## Prompts

- `android-triage` — argümanlar: `focus` (opsiyonel), `path` (zorunlu) — APK icin jadx tabanli statik triage akisi (yan etkisiz prompt).
- `binary-diff` — argümanlar: `eski` (zorunlu), `focus` (opsiyonel), `yeni` (zorunlu) — Iki surum arasi fonksiyon diff ve yama incelemesi akisi (yan etkisiz prompt).
- `dotnet-malware-triage` — argümanlar: `focus` (opsiyonel), `path` (zorunlu) — .NET ornegi icin statik zararli-yazilim triage akisi (yan etkisiz prompt).
- `elf-linux-triage` — argümanlar: `focus` (opsiyonel), `path` (zorunlu) — ELF hedefte layout -> sembol -> gadget statik triage akisi (yan etkisiz prompt).
- `evidence-report` — argümanlar: `focus` (opsiyonel), `path` (zorunlu) — Kanit paketini dogrulanmis rapora donduren akis (yan etkisiz prompt).
- `packer-triage` — argümanlar: `focus` (opsiyonel), `path` (zorunlu) — Packer/koruma tespiti icin sirali, statik-oncelikli rea akisi (yan etkisiz prompt).
- `pe-crash-triage` — argümanlar: `focus` (opsiyonel), `path` (zorunlu) — PE hedefte triage -> statik -> crash -> davranis akisi (yan etkisiz prompt).

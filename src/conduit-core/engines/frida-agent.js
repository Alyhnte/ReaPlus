"use strict";

/**
 * Guest script for one Frida session. The host loads this source and talks
 * JSON over send/recv plus rpc.exports.
 *
 * Hardware execute breakpoints use thread slots 0..3. Slot 4 does not throw
 * and does not trap, so the slot count lives here. Continuing from a hit
 * disarms that slot: Frida's CpuContext has no rflags/eflags to set the
 * resume flag, and returning with the breakpoint still armed re-traps the
 * same instruction.
 *
 * Registers and the call stack are captured only inside the exception
 * handler (last hit). There is no thread suspend or single-step API.
 */

const SLOT_COUNT = 4;
const slots = new Array(SLOT_COUNT).fill(null);
const meta = new Array(SLOT_COUNT).fill(null);
const watches = new Array(SLOT_COUNT).fill(null);
const retired = new Set();
// Slots that ever carried a data watchpoint (Dr6 bit mask).
let watchedSlots = 0;
let armedThread = null;
let stopped = null;
let closing = false;

function mainThread() {
  if (armedThread === null) {
    armedThread = Process.enumerateThreads()[0];
  }
  return armedThread;
}

function canonical(address) {
  return ptr(address).toString();
}

function moduleLabel(address) {
  const mod = Process.findModuleByAddress(address);
  if (mod === null) {
    return null;
  }
  return mod.name.replace(/\.(exe|dll)$/i, "");
}

function mainModule() {
  const mods = Process.enumerateModules();
  const want = typeof TARGET_NAME === "string" ? TARGET_NAME.toLowerCase() : "";
  for (let i = 0; i < mods.length; i += 1) {
    if (mods[i].name.toLowerCase() === want) {
      return mods[i];
    }
  }
  for (let i = 0; i < mods.length; i += 1) {
    if (/\.exe$/i.test(mods[i].name)) {
      return mods[i];
    }
  }
  return mods[0];
}

function hexOf(buffer) {
  const bytes = new Uint8Array(buffer);
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    const value = bytes[i];
    hex += (value < 16 ? "0" : "") + value.toString(16);
  }
  return hex;
}

function threadIp(thread) {
  try {
    const ctx = thread.context;
    return Process.arch === "ia32" ? ctx.eip : ctx.rip;
  } catch (error) {
    return null;
  }
}

function readEntry(mod) {
  const base = mod.base;
  const pe = base.add(base.add(0x3c).readU32());
  const entryRva = pe.add(40).readU32();
  return base.add(entryRva);
}

// Nearest export at or below the address. DebugSymbol attributes export names
// to the wrong module on Windows without PDBs, so the export table is used.
const exportIndex = new Map();
const MAX_SYMBOL_OFFSET = 0x4000;

function functionName(address) {
  try {
    const mod = Process.findModuleByAddress(address);
    if (mod === null) {
      return null;
    }
    let rows = exportIndex.get(mod.name);
    if (rows === undefined) {
      rows = mod.enumerateExports()
        .filter(function (e) { return e.type === "function"; })
        .map(function (e) { return { at: e.address, name: e.name }; })
        .sort(function (a, b) { return a.at.compare(b.at); });
      exportIndex.set(mod.name, rows);
    }
    let low = 0;
    let high = rows.length - 1;
    let found = -1;
    while (low <= high) {
      const mid = (low + high) >> 1;
      if (rows[mid].at.compare(address) <= 0) {
        found = mid;
        low = mid + 1;
      } else {
        high = mid - 1;
      }
    }
    if (found < 0) {
      return null;
    }
    const offset = ptr(address).sub(rows[found].at).toUInt32();
    if (offset > MAX_SYMBOL_OFFSET) {
      return null;
    }
    return mod.name + "!" + rows[found].name + (offset === 0 ? "" : "+0x" + offset.toString(16));
  } catch (error) {
    return null;
  }
}

// Windows CONTEXT record offsets of the exception that is being handled. Writing
// EFlags.RF there lets an armed execute breakpoint run its instruction once, and
// writing Dr0..Dr3/Dr7 keeps the restored thread state equal to ours.
const CTX = Process.arch === "ia32"
  ? { flags: 0x0, dr: [0x04, 0x08, 0x0c, 0x10], dr6: 0x14, dr7: 0x18, eflags: 0xc0, debugFlag: 0x00010010 }
  : { flags: 0x30, dr: [0x48, 0x50, 0x58, 0x60], dr6: 0x68, dr7: 0x70, eflags: 0x44, debugFlag: 0x00100010 };

function setResumeFlag(native) {
  const at = native.add(CTX.eflags);
  at.writeU32((at.readU32() | 0x10000) >>> 0);
}

function syncDebugRegisters(native, onMain) {
  let dr7 = 0;
  for (let i = 0; i < SLOT_COUNT; i += 1) {
    const watch = watches[i];
    let address = null;
    if (watch !== null) {
      const rw = watch.access === "write" ? 1 : 3;
      const len = watch.size === 1 ? 0 : watch.size === 2 ? 1 : watch.size === 8 ? 2 : 3;
      dr7 = (dr7 | (1 << (2 * i)) | (rw << (16 + 4 * i)) | (len << (18 + 4 * i))) >>> 0;
      address = watch.address;
    } else if (slots[i] !== null && onMain) {
      dr7 = (dr7 | (1 << (2 * i))) >>> 0;
      address = slots[i];
    }
    native.add(CTX.dr[i]).writePointer(address === null ? ptr(0) : ptr(address));
  }
  native.add(CTX.dr7).writeU32(dr7);
  native.add(CTX.dr6).writeU32(0);
  const flags = native.add(CTX.flags);
  flags.writeU32((flags.readU32() | CTX.debugFlag) >>> 0);
}

function compileCondition(source) {
  if (typeof source !== "string" || source === "") {
    return null;
  }
  try {
    return new Function("regs", "return (" + source + ");");
  } catch (error) {
    throw new Error("bad_condition: " + error.message);
  }
}

function findSlot(address) {
  const want = canonical(address);
  for (let i = 0; i < slots.length; i += 1) {
    if (slots[i] === want) {
      return i;
    }
  }
  return -1;
}

function freeSlot() {
  for (let i = 0; i < slots.length; i += 1) {
    if (slots[i] === null && watches[i] === null) {
      return i;
    }
  }
  return -1;
}

function generalRegisters(ctx) {
  const names = Process.arch === "ia32"
    ? ["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip"]
    : ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
  const general = {};
  for (let i = 0; i < names.length; i += 1) {
    const name = names[i];
    try {
      const value = ctx[name];
      if (value !== undefined && value !== null) {
        general[name] = value.toString();
      }
    } catch (error) {
      // Missing names stay absent. Do not invent a value.
    }
  }
  return general;
}

function captureHit(details) {
  const frames = [{
    index: 0,
    address: details.address.toString(),
    module: moduleLabel(details.address),
    function: functionName(details.address),
  }];
  let callers = [];
  try {
    callers = Thread.backtrace(details.context, Backtracer.ACCURATE);
  } catch (error) {
    callers = [];
  }
  for (let i = 0; i < callers.length && frames.length < 64; i += 1) {
    const addr = callers[i];
    frames.push({
      index: frames.length,
      address: addr.toString(),
      module: moduleLabel(addr),
      function: functionName(addr),
    });
  }
  let threadId = 0;
  try {
    threadId = typeof Process.getCurrentThreadId === "function" ? Process.getCurrentThreadId() : mainThread().id;
  } catch (error) {
    threadId = mainThread().id;
  }
  return {
    type: "breakpoint_hit",
    exception: details.type,
    address: details.address.toString(),
    threadId: threadId,
    arch: Process.arch === "ia32" ? "x86" : Process.arch,
    general: generalRegisters(details.context),
    frames: frames,
  };
}

function disarm(address) {
  const index = findSlot(address);
  if (index < 0) {
    return false;
  }
  try {
    mainThread().unsetHardwareBreakpoint(index);
  } catch (error) {
    // The slot is still dropped locally so a later continue cannot spin.
  }
  slots[index] = null;
  meta[index] = null;
  retired.add(canonical(address));
  return true;
}

rpc.exports = {
  describe: function describe() {
    const mod = mainModule();
    const arch = Process.arch === "ia32" ? "x86" : Process.arch;
    return {
      arch: arch,
      moduleBase: mod.base.toString(),
      entry: readEntry(mod).toString(),
      module: mod.name.replace(/\.(exe|dll)$/i, ""),
      path: mod.path,
    };
  },
  setBreakpoint: function setBreakpoint(address, options) {
    const want = canonical(address);
    const opts = options || {};
    const entry = {
      condition: opts.condition || null,
      test: compileCondition(opts.condition),
      logText: opts.logText || null,
      name: opts.name || null,
    };
    const existing = findSlot(want);
    if (existing >= 0) {
      meta[existing] = entry;
      return { address: want, slot: existing };
    }
    const index = freeSlot();
    if (index < 0) {
      throw new Error("no_breakpoint_slot");
    }
    mainThread().setHardwareBreakpoint(index, ptr(want));
    slots[index] = want;
    meta[index] = entry;
    retired.delete(want);
    return { address: want, slot: index };
  },
  removeBreakpoint: function removeBreakpoint(address) {
    const want = canonical(address);
    if (!disarm(want)) {
      throw new Error("missing breakpoint");
    }
    return { removed: true, address: want };
  },
  listBreakpoints: function listBreakpoints() {
    const out = [];
    for (let i = 0; i < slots.length; i += 1) {
      if (slots[i] !== null) {
        const row = { slot: i, address: slots[i], type: "hardware_execute", enabled: true };
        const info = meta[i];
        if (info !== null && info.name !== null) row.name = info.name;
        if (info !== null && info.condition !== null) row.condition = info.condition;
        if (info !== null && info.logText !== null) row.log_text = info.logText;
        out.push(row);
      }
    }
    return out;
  },
  readMemory: function readMemory(address, size) {
    const n = Math.min(Math.max(size, 1), 65536);
    const raw = ptr(address).readByteArray(n);
    if (raw === null) {
      throw new Error("unmapped");
    }
    const hex = hexOf(raw);
    let ascii = "";
    for (let i = 0; i < hex.length; i += 2) {
      const value = parseInt(hex.substr(i, 2), 16);
      ascii += value >= 32 && value < 127 ? String.fromCharCode(value) : ".";
    }
    return { address: ptr(address).toString(), size: hex.length / 2, hex: hex, ascii: ascii };
  },
  writeMemory: function writeMemory(address, hex) {
    const clean = String(hex).replace(/\s+/g, "");
    if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
      throw new Error("hex bytes rejected");
    }
    const bytes = [];
    for (let i = 0; i < clean.length; i += 2) {
      bytes.push(parseInt(clean.substr(i, 2), 16));
    }
    const target = ptr(address);
    const previous = Memory.protect(target, bytes.length, "rwx");
    target.writeByteArray(bytes);
    if (typeof previous === "string" && previous !== "") {
      try {
        Memory.protect(target, bytes.length, previous);
      } catch (error) {
        // The captured bytes are already written.
      }
    }
    return { address: target.toString(), bytesWritten: bytes.length };
  },
  searchMemory: function searchMemory(start, size, pattern, maxResults) {
    const from = ptr(start);
    const to = from.add(Math.min(size, 0x10000000));
    const found = [];
    let total = 0;
    let scanned = 0;
    const ranges = Process.enumerateRanges("r--");
    for (let i = 0; i < ranges.length; i += 1) {
      const low = ranges[i].base.compare(from) > 0 ? ranges[i].base : from;
      const end = ranges[i].base.add(ranges[i].size);
      const high = end.compare(to) < 0 ? end : to;
      if (high.compare(low) <= 0) {
        continue;
      }
      const length = high.sub(low).toUInt32();
      let matches = [];
      try {
        matches = Memory.scanSync(low, length, pattern);
      } catch (error) {
        continue;
      }
      scanned += length;
      total += matches.length;
      for (let j = 0; j < matches.length && found.length < maxResults; j += 1) {
        found.push({ address: matches[j].address.toString() });
      }
    }
    return { matches: found, totalFound: total, truncated: total > found.length, scanned: scanned };
  },
  disassemble: function disassemble(address, count) {
    let cur = ptr(address);
    const instructions = [];
    const n = Math.min(count, 64);
    for (let i = 0; i < n; i += 1) {
      let ins;
      try {
        ins = Instruction.parse(cur);
      } catch (error) {
        break;
      }
      const raw = ins.address.readByteArray(ins.size);
      instructions.push({
        address: ins.address.toString(),
        bytes: raw === null ? "" : hexOf(raw),
        mnemonic: ins.mnemonic,
        operands: ins.opStr,
      });
      cur = ins.next;
    }
    return { startAddress: ptr(address).toString(), instructions: instructions };
  },
  instructionPointer: function instructionPointer() {
    if (stopped !== null) {
      return stopped.address;
    }
    const mod = mainModule();
    const threads = Process.enumerateThreads();
    for (let i = 0; i < threads.length; i += 1) {
      const ip = threadIp(threads[i]);
      if (ip !== null && ip.compare(mod.base) >= 0 && ip.compare(mod.base.add(mod.size)) < 0) {
        return ip.toString();
      }
    }
    if (threads.length === 0) {
      throw new Error("no threads");
    }
    const ip = threadIp(threads[0]);
    if (ip === null) {
      throw new Error("no instruction pointer");
    }
    return ip.toString();
  },
  moduleRange: function moduleRange() {
    const mod = mainModule();
    return { base: mod.base.toString(), size: mod.size };
  },
  listThreads: function listThreads() {
    const threads = Process.enumerateThreads();
    let activeId = threads.length > 0 ? threads[0].id : 0;
    const mod = mainModule();
    const rows = [];
    for (let i = 0; i < threads.length; i += 1) {
      const thread = threads[i];
      const ip = threadIp(thread);
      const inside = ip !== null && ip.compare(mod.base) >= 0 && ip.compare(mod.base.add(mod.size)) < 0;
      if (inside) {
        activeId = thread.id;
      }
      rows.push({
        id: thread.id,
        state: thread.state,
        entry: thread.entrypoint && thread.entrypoint.routine ? thread.entrypoint.routine.toString() : null,
        current: false,
      });
    }
    for (let i = 0; i < rows.length; i += 1) {
      rows[i].current = rows[i].id === activeId;
    }
    return { activeThreadId: activeId, threads: rows };
  },
  threadContext: function threadContext(id) {
    if (stopped !== null && stopped.threadId === id) {
      return { threadId: id, general: stopped.general };
    }
    const threads = Process.enumerateThreads();
    let thread = null;
    for (let i = 0; i < threads.length; i += 1) {
      if (threads[i].id === id) {
        thread = threads[i];
      }
    }
    if (thread === null) {
      throw new Error("missing thread");
    }
    return { threadId: id, general: generalRegisters(thread.context) };
  },
  applyRegisters: function applyRegisters(id, general) {
    if (stopped !== null && stopped.threadId === id) {
      stopped.writes = general;
      return { applied: true, deferred: true };
    }
    const threads = Process.enumerateThreads();
    let thread = null;
    for (let i = 0; i < threads.length; i += 1) {
      if (threads[i].id === id) {
        thread = threads[i];
      }
    }
    if (thread === null) {
      throw new Error("missing thread");
    }
    try {
      const ctx = thread.context;
      const names = Object.keys(general);
      for (let i = 0; i < names.length; i += 1) {
        const name = names[i];
        if (ctx[name] === undefined || ctx[name] === null) {
          continue;
        }
        ctx[name] = ptr(general[name]);
      }
      thread.context = ctx;
    } catch (error) {
      throw new Error("capability_unsupported");
    }
    return { applied: true };
  },
  // Removes every debug register this script armed. Must run before unload:
  // an armed register with no handler left kills the target on its next hit.
  quiesce: function quiesce() {
    closing = true;
    for (let i = 0; i < slots.length; i += 1) {
      if (slots[i] !== null) {
        disarm(slots[i]);
      }
      if (watches[i] !== null) {
        unwatchSlot(i);
      }
    }
    return { stopped: stopped !== null };
  },
  watch: function watch(address, size, access, maxHits) {
    const index = freeSlot();
    if (index < 0) {
      throw new Error("no_breakpoint_slot");
    }
    const want = canonical(address);
    watchedSlots |= 1 << index;
    watches[index] = { address: want, size: size, access: access, maxHits: maxHits, hits: [], seen: 0 };
    const threads = Process.enumerateThreads();
    let armed = 0;
    for (let i = 0; i < threads.length; i += 1) {
      try {
        threads[i].setHardwareWatchpoint(index, ptr(want), size, access === "write" ? "w" : "rw");
        armed += 1;
      } catch (error) {
        // A thread that cannot be modified is left out; `threads` reports the rest.
      }
    }
    if (armed === 0) {
      watches[index] = null;
      throw new Error("could not arm a watchpoint on any thread");
    }
    return { slot: index, address: want, threads: armed };
  },
  watchResult: function watchResult(slot) {
    const entry = watches[slot];
    return entry === null ? { hits: [], seen: 0 } : { hits: entry.hits, seen: entry.seen };
  },
  unwatch: function unwatch(slot) {
    const entry = watches[slot];
    if (entry === null) {
      return { hits: [], seen: 0 };
    }
    unwatchSlot(slot);
    return { hits: entry.hits, seen: entry.seen };
  },
  listModules: function listModules() {
    return Process.enumerateModules().map(function (m) {
      return { name: m.name, base: m.base.toString(), size: m.size, path: m.path };
    });
  },
  listExports: function listExports(moduleName, filter, limit) {
    const mod = Process.getModuleByName(moduleName);
    const test = wildcard(filter);
    const all = mod.enumerateExports().filter(function (e) { return test(e.name); });
    return {
      module: mod.name,
      total: all.length,
      exports: all.slice(0, limit).map(function (e) {
        return { name: e.name, address: e.address.toString(), type: e.type };
      }),
    };
  },
  resolveSymbol: function resolveSymbol(expression) {
    const bang = expression.indexOf("!");
    if (bang < 0) {
      throw new Error("bad_symbol: use module!name");
    }
    const wanted = expression.slice(0, bang).toLowerCase();
    const name = expression.slice(bang + 1);
    const mods = Process.enumerateModules();
    for (let i = 0; i < mods.length; i += 1) {
      const full = mods[i].name.toLowerCase();
      if (full !== wanted && full.replace(/\.(exe|dll)$/, "") !== wanted) {
        continue;
      }
      const found = mods[i].findExportByName(name);
      if (found !== null) {
        return { address: found.toString(), module: mods[i].name, name: name };
      }
    }
    throw new Error("bad_symbol: no export " + expression);
  },
  symbolAt: function symbolAt(address) {
    const at = ptr(address);
    const mod = Process.findModuleByAddress(at);
    return {
      address: at.toString(),
      module: mod === null ? null : mod.name,
      offset: mod === null ? null : "0x" + at.sub(mod.base).toString(16),
      symbol: functionName(at),
    };
  },
};

function wildcard(pattern) {
  if (typeof pattern !== "string" || pattern === "" || pattern === "*") {
    return function () { return true; };
  }
  const body = pattern.split("*").map(function (part) {
    return part.replace(/[.+?^${}()|[\]\\]/g, "\\$&");
  }).join(".*");
  const re = new RegExp("^" + body + "$", "i");
  return function (name) { return re.test(name); };
}

function unwatchSlot(index) {
  watches[index] = null;
  const threads = Process.enumerateThreads();
  for (let i = 0; i < threads.length; i += 1) {
    try {
      threads[i].unsetHardwareWatchpoint(index);
    } catch (error) {
      // Thread gone or not modifiable; the handler also clears registers on a late trap.
    }
  }
}

// Data watchpoints trap after the access, so they are recorded and the thread
// continues at once with the watchpoint still armed.
function watchHit(details) {
  const native = details.nativeContext;
  if (!native) {
    return false;
  }
  const dr6 = native.add(CTX.dr6).readU32();
  let handled = false;
  for (let i = 0; i < SLOT_COUNT; i += 1) {
    const entry = watches[i];
    if (entry === null || (dr6 & (1 << i)) === 0) {
      continue;
    }
    handled = true;
    entry.seen += 1;
    if (entry.hits.length < entry.maxHits) {
      const hit = captureHit(details);
      let value = null;
      try {
        value = hexOf(ptr(entry.address).readByteArray(entry.size));
      } catch (error) {
        value = null;
      }
      entry.hits.push({
        ip: hit.address,
        symbol: functionName(details.address),
        thread_id: hit.threadId,
        value_hex: value,
        registers: hit.general,
        frames: hit.frames.slice(0, 16),
      });
    }
  }
  if (handled) {
    syncDebugRegisters(native, Process.getCurrentThreadId() === mainThread().id);
  }
  return handled;
}

Process.setExceptionHandler(function onException(details) {
  const native = details.nativeContext;
  const index = findSlot(details.address);
  if (index < 0) {
    if (watches.some(function (w) { return w !== null; }) && watchHit(details)) {
      return true;
    }
    // A trap of a breakpoint or watchpoint removed a moment ago (it was taken
    // while still armed, handled after): clear the registers, go on. Left
    // unclaimed it kills the target with STATUS_SINGLE_STEP.
    if (native && details.type === "single-step" &&
        (retired.has(details.address.toString()) || (native.add(CTX.dr6).readU32() & watchedSlots) !== 0)) {
      syncDebugRegisters(native, true);
      return true;
    }
    return false;
  }
  const info = meta[index];
  if (native && info !== null && info.test !== null) {
    let pass = false;
    try {
      pass = !!info.test(generalRegisters(details.context));
    } catch (error) {
      send({ type: "condition_error", address: details.address.toString(), error: String(error) });
      pass = true;
    }
    if (!pass) {
      setResumeFlag(native);
      return true;
    }
  }
  const hit = captureHit(details);
  if (info !== null && info.logText !== null) {
    hit.log_text = info.logText;
  }
  stopped = { threadId: hit.threadId, address: hit.address, general: hit.general, writes: null };
  send(hit);
  if (!closing) {
    recv("resume", function onResume() {}).wait();
  }
  const writes = stopped.writes;
  stopped = null;
  if (writes !== null) {
    const names = Object.keys(writes);
    for (let i = 0; i < names.length; i += 1) {
      try {
        details.context[names[i]] = ptr(writes[names[i]]);
      } catch (error) {
        send({ type: "register_write_failed", register: names[i], error: String(error) });
      }
    }
  }
  if (native) {
    // The breakpoint stays armed (unless removed meanwhile): run this instruction once.
    setResumeFlag(native);
    syncDebugRegisters(native, Process.getCurrentThreadId() === mainThread().id);
    send({ type: "breakpoint_resumed", address: details.address.toString() });
    return true;
  }
  // Without the native context the resume flag cannot be set, so the slot is
  // disarmed or the thread would re-trap on the same instruction forever.
  try {
    mainThread().unsetHardwareBreakpoint(index);
  } catch (error) {
    send({ type: "breakpoint_consumed", address: details.address.toString(), slot: index, error: String(error) });
    slots[index] = null;
    return true;
  }
  slots[index] = null;
  send({ type: "breakpoint_consumed", address: details.address.toString(), slot: index });
  return true;
});

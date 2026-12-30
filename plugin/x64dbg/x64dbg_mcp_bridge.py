"""ReaPlus bridge: newline-delimited JSON over loopback, running inside x64dbg / x32dbg.

Request  {id, method, params, authToken, protocolVersion:"2"}
Reply    {id, success, data | error}
Push     {type:"stateChange", state} | {type:"debugEvent", event}
"""
import ctypes as C
import hmac
import json
import os
import queue as queues
import re
import socket
import struct
import threading
import time
import traceback

import x64dbg_bridge_sdk as dbg

PROTOCOL = "2"
HOST = os.environ.pop("BRIDGE_HOST", "127.0.0.1")
PORT = int(os.environ.pop("BRIDGE_PORT", "0"))
# Popped so that the debuggee, which inherits this environment, never sees it.
TOKEN = os.environ.pop("BRIDGE_AUTH_TOKEN", "")
KEEP = os.environ.get("KEEP_DEBUGGER") == "1"
HANDLE = globals().get("PLUGIN_HANDLE", 0)
IP = "rip" if dbg.X64 else "eip"
GENERAL = (["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11",
            "r12", "r13", "r14", "r15", "rip"] if dbg.X64 else
           ["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip"])
FLAG_BITS = {"cf": 0, "pf": 2, "af": 4, "zf": 6, "sf": 7, "tf": 8, "if": 9, "df": 10, "of": 11}
SOFTWARE = ("software",)
HARDWARE = {"hardware_execute": "x", "hardware_read": "r", "hardware_write": "w", "hardware_access": "r"}
MEMORY = {"memory_read": "r", "memory_write": "w", "memory_access": "a"}


def hexa(value):
    return "0x%x" % value


class Failure(Exception):
    pass


class Target:
    """Run-state tracking fed by debugger callbacks."""

    def __init__(self):
        self.changed = threading.Condition()
        self.stops = 0
        self.reason = None
        self.pause_reason = None
        self.ended = False
        self.breakpoints = {}
        self.frozen = set()
        self.attached = False
        self.clients = []
        self.pushes = queues.Queue()
        dbg.on(HANDLE, [dbg.CB_BREAKPOINT, dbg.CB_EXCEPTION, dbg.CB_STEPPED, dbg.CB_SYSTEMBREAKPOINT,
                        dbg.CB_PAUSEDEBUG, dbg.CB_RESUMEDEBUG, dbg.CB_EXITPROCESS, dbg.CB_STOPDEBUG,
                        dbg.CB_CREATEPROCESS], self.event)
        threading.Thread(target=self.publish, daemon=True).start()

    def event(self, kind):
        with self.changed:
            if kind == dbg.CB_BREAKPOINT:
                self.reason = "breakpoint"
            elif kind == dbg.CB_EXCEPTION:
                self.reason = "exception"
            elif kind == dbg.CB_STEPPED:
                self.reason = "single_step"
            elif kind == dbg.CB_SYSTEMBREAKPOINT:
                self.reason = "system_breakpoint"
            elif kind == dbg.CB_PAUSEDEBUG:
                self.stops += 1
                self.pause_reason = self.reason or "paused"
                self.reason = None
                self.pushes.put({"type": "stateChange", "state": "paused"})
                self.pushes.put({"type": "debugEvent", "event": {"reason": self.pause_reason}})
            elif kind == dbg.CB_RESUMEDEBUG:
                self.pause_reason = None
                self.pushes.put({"type": "stateChange", "state": "running"})
            elif kind == dbg.CB_CREATEPROCESS:
                self.ended = False
            else:
                self.ended = True
                self.pushes.put({"type": "stateChange", "state": "terminated"})
            self.changed.notify_all()

    def publish(self):
        while True:
            message = self.pushes.get()
            for client in list(self.clients):
                client.send(message)

    def wait(self, after, timeout):
        """True once a stop newer than `after` (or the exit) happened."""
        deadline = time.monotonic() + timeout
        with self.changed:
            while self.stops <= after and not self.ended:
                left = deadline - time.monotonic()
                if left <= 0:
                    return False
                self.changed.wait(min(left, 0.5))
        settle = time.monotonic() + 2
        while not self.ended and dbg.DbgIsRunning() and time.monotonic() < settle:
            time.sleep(0.01)
        return True


T = None


def require_target():
    if not dbg.DbgIsDebugging():
        raise Failure("no debuggee is loaded")


def require_paused():
    require_target()
    if dbg.DbgIsRunning():
        raise Failure("the debuggee is running; pause it first")


def address_of(value):
    """Hex, decimal, module!export or any x64dbg expression."""
    text = str(value).strip()
    if text.isdigit():
        return int(text)
    if "!" in text:
        module, name = text.split("!", 1)
        for row in exports_of(find_module(module)):
            if row["name"] == name:
                return int(row["address"], 16)
    found = dbg.evaluate(text)
    if found is None:
        raise Failure("cannot evaluate address: " + text)
    return found


def register(name):
    value = dbg.evaluate(name)
    if value is None:
        raise Failure("cannot read register " + name)
    return value


def stop_report(reached_timeout=False):
    if T.ended or not dbg.DbgIsDebugging():
        return {"reason": "exited", "address": "0x0"}
    if reached_timeout or dbg.DbgIsRunning():
        return {"reason": "running", "address": "0x0"}
    return {"reason": T.pause_reason or "paused", "address": hexa(register(IP))}


def resume_and_wait(command, timeout):
    before = T.stops
    dbg.queue(command)
    if timeout <= 0:
        deadline = time.monotonic() + 2
        while not dbg.DbgIsRunning() and T.stops == before and time.monotonic() < deadline:
            time.sleep(0.01)
        return stop_report() if T.stops > before else {"reason": "running", "address": "0x0"}
    return stop_report(not T.wait(before, timeout))


# -- modules -----------------------------------------------------------------

def module_rows():
    require_target()
    return dbg.modules(register("$pid"))


def find_module(name):
    want = name.lower()
    for row in module_rows():
        full = row["name"].lower()
        if want in (full, os.path.splitext(full)[0]):
            return row
    raise Failure("module not loaded: " + name)


def exports_of(module):
    base = module["base"]

    def at(rva, size):
        data = dbg.read(base + rva, size)
        if data is None:
            raise Failure("cannot read the export table of " + module["name"])
        return data

    def text(rva):
        out = b""
        while b"\0" not in out and len(out) < 512:
            chunk = dbg.read(base + rva + len(out), 32)
            if chunk is None:
                break
            out += chunk
        return out.split(b"\0")[0].decode("utf-8", "replace")

    header = struct.unpack("<I", at(0x3C, 4))[0]
    magic = struct.unpack("<H", at(header + 24, 2))[0]
    rva, size = struct.unpack("<II", at(header + 24 + (112 if magic == 0x20B else 96), 8))
    if rva == 0:
        return []
    table = at(rva, 40)
    ordinal_base, functions, names, function_rva, name_rva, ordinal_rva = struct.unpack("<6I", table[16:40])
    targets = struct.unpack("<%dI" % functions, at(function_rva, 4 * functions)) if functions else ()
    name_list = struct.unpack("<%dI" % names, at(name_rva, 4 * names)) if names else ()
    ordinals = struct.unpack("<%dH" % names, at(ordinal_rva, 2 * names)) if names else ()
    rows = []
    for index, pointer in enumerate(name_list):
        target = targets[ordinals[index]]
        if rva <= target < rva + size:
            continue  # forwarder string, not code in this module
        rows.append({"name": text(pointer), "address": hexa(base + target), "type": "function"})
    return rows


_export_cache = {}


def symbol_for(address):
    for row in module_rows():
        if row["base"] <= address < row["base"] + row["size"]:
            stem = os.path.splitext(row["name"])[0]
            offset = hexa(address - row["base"])
            label = dbg.label_at(address)
            if label:
                return row["name"], offset, stem + "!" + label
            key = (row["path"], row["base"])
            if key not in _export_cache:
                try:
                    _export_cache[key] = sorted((int(e["address"], 16), e["name"]) for e in exports_of(row))
                except (Failure, struct.error):
                    _export_cache[key] = []
            best = None
            for start, name in _export_cache[key]:
                if start > address:
                    break
                best = (start, name)
            # A far-off export is a guess, not the function containing the address.
            if best and address - best[0] < 0x1000:
                delta = address - best[0]
                return row["name"], offset, stem + "!" + best[1] + ("+" + hexa(delta) if delta else "")
            return row["name"], offset, row["name"] + "+" + offset
    return None, None, dbg.label_at(address)


# -- methods -----------------------------------------------------------------

def probe(_):
    return {"protocolVersion": PROTOCOL}


SAVED_EVENTS = {}


def set_events(entry, system=0):
    for key, value in (("SystemBreakpoint", system), ("TlsCallbacks", 0), ("EntryBreakpoint", entry),
                       ("AttachBreakpoint", 1)):
        if key not in SAVED_EVENTS:
            previous = dbg.duint(0)
            if dbg.BridgeSettingGetUint(b"Events", key.encode(), C.byref(previous)):
                SAVED_EVENTS[key] = previous.value
        dbg.BridgeSettingSetUint(b"Events", key.encode(), value)
    dbg.DbgSettingsUpdated()


def restore_events():
    """Put the user's Events settings back as they were before the session."""
    for key, value in SAVED_EVENTS.items():
        dbg.BridgeSettingSetUint(b"Events", key.encode(), value)
    SAVED_EVENTS.clear()
    dbg.DbgSettingsUpdated()


def quoted(text):
    return '"' + text.replace('"', '\\"') + '"'


# x64dbg keeps breakpoints in a per-target database that the user shares with this
# bridge. Everything the bridge sets carries OWN in its name, so that only those are
# ever removed -- including leftovers that an earlier session's database still holds.
OWN = "rea:"
DELETE = {"software": "bc", "hardware": "bphc", "memory": "bpmc"}
NAME = {"software": "SetBreakpointName", "hardware": "SetHardwareBreakpointName",
        "memory": "SetMemoryBreakpointName"}


def own(row):
    return row["name"].startswith(OWN)


def user_breakpoint(kind, address):
    for row in dbg.breakpoints():
        if row["kind"] == kind and row["address"] == address and not own(row) and not row["singleshot"]:
            return row
    return None


def mark_own(kind, address, label=""):
    return dbg.command("%s %s, %s" % (NAME[kind], hexa(address), quoted(OWN + label)))


def remove_own_breakpoints():
    """Delete what the bridge set; the user's breakpoints are left as they are."""
    for row in dbg.breakpoints():
        if own(row):
            dbg.command("%s %s" % (DELETE[row["kind"]], hexa(row["address"])))
    T.breakpoints.clear()


def target_info():
    pid = register("$pid")
    entry = dbg.evaluate("mod.entry(mod.main())") or 0
    return {"pid": pid, "architecture": "x64" if dbg.X64 else "x86", "entryPoint": hexa(entry)}


def load(params):
    path = params["executablePath"]
    stop_at_entry = bool(params.get("breakOnEntry", True))
    set_events(1 if stop_at_entry else 0)
    T.breakpoints.clear()
    T.frozen.clear()
    T.ended = False
    T.attached = False
    before = T.stops
    dbg.queue("init %s, %s, %s" % (quoted(path), quoted(params.get("commandLineArgs", "")),
                                  quoted(os.path.dirname(path))))
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        if dbg.DbgIsDebugging():
            if stop_at_entry and T.stops > before and not dbg.DbgIsRunning():
                break
            if not stop_at_entry:
                break
        if T.ended:
            break
        time.sleep(0.05)
    if not dbg.DbgIsDebugging():
        raise Failure("x64dbg could not start the target (see the x64dbg log)")
    remove_own_breakpoints()
    if params.get("autoAnalyze"):
        dbg.command("analyse")
    return target_info()


def attach(params):
    set_events(0)
    T.breakpoints.clear()
    T.frozen.clear()
    T.ended = False
    T.attached = True
    before = T.stops
    dbg.queue("attach .%d" % int(params["pid"]))
    deadline = time.monotonic() + 30
    while not dbg.DbgIsDebugging() and time.monotonic() < deadline:
        time.sleep(0.05)
    if not dbg.DbgIsDebugging():
        raise Failure("x64dbg could not attach to pid %s" % params["pid"])
    # An attach does not necessarily stop: give it a moment, then settle the requested state.
    T.wait(before, 1.5)
    remove_own_breakpoints()
    if params.get("breakOnEntry", True):
        if dbg.DbgIsRunning():
            resume_and_wait("pause", 10)
    elif not dbg.DbgIsRunning():
        resume_and_wait("run", 0)
    if params.get("autoAnalyze"):
        dbg.command("analyse")
    return target_info()


def leave(command):
    if dbg.DbgIsDebugging():
        remove_own_breakpoints()
        dbg.queue(command)
        deadline = time.monotonic() + 10
        while dbg.DbgIsDebugging() and time.monotonic() < deadline:
            time.sleep(0.05)
        if dbg.DbgIsDebugging():
            raise Failure("x64dbg did not finish " + command)
    T.breakpoints.clear()
    restore_events()
    return {"status": "ok"}


def detach(_):
    return leave("detach")


def stop(_):
    return leave("StopDebug")


def state(_):
    if T.ended:
        return {"state": "terminated", "pauseReason": None, "terminationReason": "process_exit"}
    if not dbg.DbgIsDebugging():
        return {"state": "idle", "pauseReason": None, "terminationReason": None}
    running = bool(dbg.DbgIsRunning())
    return {"state": "running" if running else "paused",
            "pauseReason": None if running else T.pause_reason, "terminationReason": None}


def breakpoint_text(kind, verb, address, text):
    prefix = {"software": "Breakpoint", "hardware": "HardwareBreakpoint", "memory": "MemoryBreakpoint"}[kind]
    if not dbg.command("Set%s%s %s, %s" % (prefix, verb, hexa(address), quoted(text))):
        raise Failure("x64dbg rejected the breakpoint %s: %s" % (verb.lower(), text))


def set_breakpoint(params):
    require_target()
    address = address_of(params["address"])
    wanted = params.get("type", "software")
    if address in T.breakpoints:
        remove_breakpoint({"address": hexa(address)})
    group = "software" if wanted in SOFTWARE else "hardware" if wanted in HARDWARE else "memory"
    theirs = user_breakpoint(group, address) if wanted in SOFTWARE or wanted in HARDWARE or wanted in MEMORY else None
    if theirs:
        # The user's own breakpoint already stops here; rewriting it would lose their settings.
        if theirs["enabled"] and not any(params.get(key) for key in ("condition", "logText", "name")):
            return {"address": hexa(address), "resolved": True, "owner": "user"}
        raise Failure("the user already has a %s%s breakpoint at %s; it is not changed"
                      % ("" if theirs["enabled"] else "disabled ", group, hexa(address)))
    if wanted in SOFTWARE:
        kind, ok = "software", dbg.command("bp " + hexa(address))
    elif wanted in HARDWARE:
        size = 1 if wanted == "hardware_execute" else int(params.get("size", 1))
        kind, ok = "hardware", dbg.command("bph %s, %s, %d" % (hexa(address), HARDWARE[wanted], size))
    elif wanted in MEMORY:
        kind, ok = "memory", dbg.command("bpm %s, 1, %s" % (hexa(address), MEMORY[wanted]))
    else:
        raise Failure("unknown breakpoint type: " + wanted)
    if not ok:
        raise Failure("x64dbg could not set a %s breakpoint at %s" % (wanted, hexa(address)))
    T.breakpoints[address] = {"address": hexa(address), "type": wanted, "kind": kind}
    try:
        if not mark_own(kind, address, str(params.get("name") or "")[:200]):
            raise Failure("x64dbg could not tag the breakpoint at " + hexa(address))
        if params.get("name"):
            T.breakpoints[address]["name"] = params["name"]
        for key, verb in (("condition", "Condition"), ("logText", "Log")):
            if params.get(key):
                breakpoint_text(kind, verb, address, params[key])
                T.breakpoints[address][key] = params[key]
    except Failure:
        remove_breakpoint({"address": hexa(address)})
        raise
    return {"address": hexa(address), "resolved": True}


def remove_breakpoint(params):
    require_target()
    address = address_of(params["address"])
    row = T.breakpoints.pop(address, None)
    if row is not None:
        dbg.command("%s %s" % (DELETE[row["kind"]], hexa(address)))
        return {"status": "removed"}
    mine = [r for r in dbg.breakpoints() if r["address"] == address and own(r)]
    for found in mine:
        dbg.command("%s %s" % (DELETE[found["kind"]], hexa(address)))
    if mine:
        return {"status": "removed"}
    if any(user_breakpoint(kind, address) for kind in DELETE):
        return {"status": "kept_user_breakpoint"}
    raise Failure("no breakpoint at " + hexa(address))


def list_breakpoints(_):
    rows = [{k: v for k, v in row.items() if k != "kind"} for row in T.breakpoints.values()]
    if dbg.DbgIsDebugging():
        for row in dbg.breakpoints():
            if not own(row) and not row["singleshot"]:
                rows.append({"address": hexa(row["address"]), "type": row["kind"], "owner": "user",
                             "enabled": row["enabled"], **({"name": row["name"]} if row["name"] else {})})
    return {"breakpoints": rows}


def continue_(params):
    require_target()
    timeout = float(params.get("timeoutMs", 30000)) / 1000
    if dbg.DbgIsRunning():
        return wait(params)
    return resume_and_wait("run", timeout)


def wait(params):
    require_target()
    timeout = float(params.get("timeoutMs", 30000)) / 1000
    before = T.stops
    if not dbg.DbgIsRunning():
        return stop_report()
    return stop_report(not T.wait(before, timeout))


def pause(_):
    require_target()
    if not dbg.DbgIsRunning():
        return stop_report()
    report = resume_and_wait("pause", 10)
    if report["reason"] == "running":
        raise Failure("the debuggee did not pause")
    return report


def step(command, params):
    require_paused()
    for _ in range(int(params.get("count", 1))):
        report = resume_and_wait(command, 20)
        if report["reason"] in ("running", "exited"):
            break
    if report["reason"] == "exited":
        return {"address": "0x0"}
    address = register(IP)
    module, _offset, symbol = symbol_for(address)
    return {"address": hexa(address), "disassembly": dbg.instruction_at(address)[0],
            **({"module": module} if module else {}), **({"function": symbol} if symbol else {})}


def run_to(params):
    require_paused()
    address = address_of(params["address"])
    theirs = None if address in T.breakpoints else user_breakpoint("software", address)
    temporary = address not in T.breakpoints and theirs is None
    if temporary:
        if not dbg.command("bp " + hexa(address)):
            raise Failure("x64dbg could not set a breakpoint at " + hexa(address))
        mark_own("software", address)
    enabled_here = bool(theirs and not theirs["enabled"] and dbg.command("bpe " + hexa(address)))
    report = resume_and_wait("run", float(params.get("timeoutMs", 25000)) / 1000)
    if dbg.DbgIsDebugging():
        if temporary:
            dbg.command("bc " + hexa(address))
        if enabled_here:
            dbg.command("bpd " + hexa(address))
    reached = report["reason"] not in ("running", "exited") and register(IP) == address
    return {"stopAddress": report["address"], "reason": report["reason"], "reached": reached}


def hide(_):
    require_paused()
    if not dbg.command("hide"):
        raise Failure("x64dbg rejected the hide command")
    return {"status": "hidden"}


def registers_get(params):
    require_paused()
    flags_value = register("cflags")
    out = {"general": {name: hexa(register(name)) for name in GENERAL},
           "flags": {name: bool(flags_value >> bit & 1) for name, bit in FLAG_BITS.items()}}
    out["general"]["eflags"] = hexa(flags_value)
    if params.get("includeSegment"):
        out["segment"] = {n: hexa(register(n)) for n in ("cs", "ds", "es", "fs", "gs", "ss")}
    if params.get("includeDebug"):
        out["debug"] = {n: hexa(register(n)) for n in ("dr0", "dr1", "dr2", "dr3", "dr6", "dr7")}
    return out


def registers_set(params):
    require_paused()
    name = str(params["register"]).lower()
    if not re.fullmatch(r"[a-z][a-z0-9]{1,5}", name):
        raise Failure("unknown register: " + name)
    if name in ("eflags", "rflags"):
        name = "cflags"
    value = address_of(params["value"])
    if not dbg.command("mov %s, %s" % (name, hexa(value))):
        raise Failure("x64dbg could not set " + name)
    return {"register": name, "value": hexa(value)}


def call_stack(params):
    require_paused()
    limit = int(params.get("maxFrames", 50))
    addresses = [register(IP)] + [to for _from, to in dbg.call_stack() if to]
    frames = []
    for index, address in enumerate(addresses[:limit]):
        module, _offset, symbol = symbol_for(address)
        frame = {"index": index, "address": hexa(address)}
        if index + 1 < len(addresses):
            frame["returnAddress"] = hexa(addresses[index + 1])
        if module:
            frame["module"] = module
        if symbol:
            frame["function"] = symbol
        frames.append(frame)
    return {"threadId": dbg.threads()[1] or 0, "frames": frames}


def get_modules(_):
    out = []
    for row in module_rows():
        entry = dbg.evaluate("mod.entry(%s)" % hexa(row["base"])) or 0
        out.append({"name": row["name"], "base": hexa(row["base"]), "size": str(row["size"]),
                    "path": row["path"], "entry": hexa(entry)})
    return {"modules": out}


def module_exports(params):
    module = find_module(params["module"])
    wanted = params.get("filter") or "*"
    pattern = re.compile(".*".join(re.escape(part) for part in wanted.split("*")), re.I)
    match = pattern.fullmatch if "*" in wanted else pattern.search
    rows = [row for row in exports_of(module) if wanted == "*" or match(row["name"])]
    return {"module": module["name"], "total": len(rows), "exports": rows[: int(params.get("limit", 100))]}


def resolve(params):
    return {"address": hexa(address_of(params["expression"]))}


def symbol_at(params):
    address = address_of(params["address"])
    module, offset, symbol = symbol_for(address)
    return {"address": hexa(address), "module": module, "offset": offset, "symbol": symbol}


def disassemble(params):
    require_target()
    address = address_of(params["address"])
    rows = []
    for _ in range(int(params.get("count", 16))):
        text, size = dbg.instruction_at(address)
        data = dbg.read(address, size) if size > 0 else None
        if data is None:
            break
        mnemonic, _sep, operands = text.partition(" ")
        rows.append({"address": hexa(address), "bytes": data.hex(), "mnemonic": mnemonic, "operands": operands})
        address += size
    if not rows:
        raise Failure("no readable instructions at " + hexa(address))
    return {"instructions": rows}


def assemble(params):
    require_paused()
    address = address_of(params["address"])
    try:
        data = dbg.assemble(address, params["instruction"])
    except ValueError as error:
        raise Failure(str(error))
    if not dbg.write(address, data):
        raise Failure("cannot write at " + hexa(address))
    return {"address": hexa(address), "bytes": data.hex(), "size": len(data), "bytesWritten": len(data)}


def memory_read(params):
    require_target()
    address, size = address_of(params["address"]), int(params["size"])
    data = dbg.read(address, size)
    if data is None:
        raise Failure("cannot read %d bytes at %s" % (size, hexa(address)))
    return {"address": hexa(address), "size": len(data), "hex": data.hex(),
            "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in data)}


def memory_write(params):
    require_target()
    address, data = address_of(params["address"]), bytes.fromhex(params["hexBytes"])
    if not dbg.write(address, data):
        raise Failure("cannot write %d bytes at %s" % (len(data), hexa(address)))
    return {"bytesWritten": len(data)}


def memory_search(params):
    require_target()
    text = params["pattern"]
    if params.get("searchType") == "ascii":
        pattern, length = re.escape(text.encode("utf-8")), len(text.encode("utf-8"))
    else:
        tokens = text.split()
        pattern = b"".join(b"." if "?" in t else re.escape(bytes.fromhex(t)) for t in tokens)
        length = len(tokens)
    finder = re.compile(b"(?=" + pattern + b")", re.S)
    start, end = address_of(params["startAddress"]), address_of(params["endAddress"])
    end = min(end, start + 0x10000000)
    limit = int(params.get("maxResults", 100))
    matches, total, tail, tail_at, at = [], 0, b"", start, start
    while at < end:
        size = min(0x100000, end - at)
        data = dbg.read(at, size)
        if data is None:  # walk the block page by page around unmapped holes
            size = min(0x1000 - (at & 0xFFF), end - at)
            data = dbg.read(at, size)
        if data is None:
            tail, at = b"", at + size
            continue
        block, base = (tail + data, tail_at) if tail else (data, at)
        for found in finder.finditer(block):
            total += 1
            if len(matches) < limit:
                matches.append({"address": hexa(base + found.start())})
        keep = max(length - 1, 0)
        tail = block[-keep:] if keep else b""
        at += size
        tail_at = at - len(tail)
    return {"matches": matches, "totalFound": total, "truncated": total > len(matches)}


def thread_list(_):
    require_target()
    rows, active = dbg.threads()
    return {"activeThreadId": active,
            "threads": [{"id": r["id"], "entry": hexa(r["start"]), "name": r["name"], "cip": hexa(r["cip"]),
                         "state": "frozen" if r["id"] in T.frozen else "active"} for r in rows]}


def thread_command(command, thread_id):
    if not dbg.command("%s %s" % (command, hexa(int(thread_id)))):
        raise Failure("x64dbg rejected %s for thread %s" % (command, thread_id))


def thread_switch(params):
    require_paused()
    thread_command("switchthread", params["threadId"])
    return {"threadId": params["threadId"], "address": hexa(register(IP))}


def thread_freeze(params):
    require_target()
    thread_command("suspendthread" if params.get("frozen") else "resumethread", params["threadId"])
    (T.frozen.add if params.get("frozen") else T.frozen.discard)(int(params["threadId"]))
    return {"threadId": params["threadId"], "frozen": bool(params.get("frozen"))}


METHODS = {
    "protocol.probe": probe, "debug.load": load, "debug.attach": attach, "debug.detach": detach,
    "debug.stop": stop, "debug.getState": state, "state.get": state,
    "debug.setBreakpoint": set_breakpoint, "debug.removeBreakpoint": remove_breakpoint,
    "debug.listBreakpoints": list_breakpoints, "debug.continue": continue_, "debug.wait": wait,
    "debug.pause": pause, "debug.stepInto": lambda p: step("StepInto", p),
    "debug.stepOver": lambda p: step("StepOver", p), "debug.runToAddress": run_to, "debug.hide": hide,
    "registers.get": registers_get, "registers.set": registers_set, "stack.getCallStack": call_stack,
    "analysis.getModules": get_modules, "analysis.moduleExports": module_exports,
    "analysis.resolve": resolve, "analysis.symbolAt": symbol_at, "analysis.disassemble": disassemble,
    "code.assemble": assemble, "memory.read": memory_read, "memory.write": memory_write,
    "memory.search": memory_search, "threads.list": thread_list, "threads.switch": thread_switch,
    "threads.setFrozen": thread_freeze,
}


def log(text):
    path = os.path.join(os.path.dirname(os.path.abspath(dbg.__file__)), "mcp_loader_debug.log")
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(text + "\n")


class Client:
    def __init__(self, connection):
        self.connection = connection
        self.lock = threading.Lock()
        self.authenticated = False

    def send(self, message):
        if message.get("type") and not self.authenticated:
            return
        data = (json.dumps(message) + "\n").encode("utf-8")
        with self.lock:
            try:
                self.connection.sendall(data)
            except OSError:
                pass

    def handle(self, request):
        ident = request.get("id")
        try:
            if not TOKEN or not hmac.compare_digest(str(request.get("authToken", "")).encode(), TOKEN.encode()):
                raise Failure("authentication failed")
            self.authenticated = True
            method = METHODS.get(request.get("method"))
            if method is None:
                raise Failure("unknown method: %s" % request.get("method"))
            self.send({"id": ident, "success": True, "data": method(request.get("params") or {})})
        except Failure as error:
            self.send({"id": ident, "success": False, "error": str(error)})
        except Exception as error:  # the reply must arrive even for a bridge bug
            log(traceback.format_exc())
            self.send({"id": ident, "success": False, "error": "%s: %s" % (type(error).__name__, error)})

    def serve(self):
        T.clients.append(self)
        buffer = b""
        try:
            while True:
                chunk = self.connection.recv(65536)
                if not chunk or len(buffer) > 16 * 1024 * 1024:
                    break
                buffer += chunk
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    if not line.strip():
                        continue
                    try:
                        request = json.loads(line)
                    except ValueError:
                        continue
                    # One thread per request: a waiting continue must not block pause or getState.
                    threading.Thread(target=self.handle, args=(request,), daemon=True).start()
        except OSError:
            pass
        finally:
            T.clients.remove(self)
            self.connection.close()
            if self.authenticated and not any(c.authenticated for c in T.clients):
                abandon()


def abandon():
    """The server is gone: release the debuggee and close this hidden debugger."""
    if KEEP:
        return
    try:
        leave("detach" if T.attached else "StopDebug")
    except Exception:  # the debugger is being closed either way
        log(traceback.format_exc())
    os._exit(0)


def main():
    global T
    if not PORT or not TOKEN:
        log("bridge: BRIDGE_PORT / BRIDGE_AUTH_TOKEN missing; not listening")
        return
    if HOST not in ("127.0.0.1", "::1", "localhost"):
        log("bridge: refusing to listen on a non-loopback address")
        return
    T = Target()
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind((HOST, PORT))
    server.listen(4)
    log("bridge: listening on %s:%d" % (HOST, PORT))
    while True:
        connection, _address = server.accept()
        threading.Thread(target=Client(connection).serve, daemon=True).start()


main()

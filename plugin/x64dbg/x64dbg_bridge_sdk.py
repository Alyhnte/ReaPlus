"""ctypes view of the x64dbg / x32dbg bridge, for code running inside the debugger process."""
import ctypes as C
from ctypes import wintypes as W

X64 = C.sizeof(C.c_void_p) == 8
duint = C.c_size_t

_bridge = C.CDLL("x64bridge.dll" if X64 else "x32bridge.dll")
_dbg = C.CDLL("x64dbg.dll" if X64 else "x32dbg.dll")
_k32 = C.WinDLL("kernel32", use_last_error=True)


def _fn(lib, name, restype, *argtypes):
    function = getattr(lib, name)
    function.restype = restype
    function.argtypes = list(argtypes)
    return function


DbgCmdExec = _fn(_bridge, "DbgCmdExec", C.c_bool, C.c_char_p)
DbgCmdExecDirect = _fn(_bridge, "DbgCmdExecDirect", C.c_bool, C.c_char_p)
DbgIsDebugging = _fn(_bridge, "DbgIsDebugging", C.c_bool)
DbgIsRunning = _fn(_bridge, "DbgIsRunning", C.c_bool)
DbgEval = _fn(_bridge, "DbgEval", duint, C.c_char_p, C.POINTER(C.c_bool))
DbgMemRead = _fn(_bridge, "DbgMemRead", C.c_bool, duint, C.c_void_p, duint)
DbgMemWrite = _fn(_bridge, "DbgMemWrite", C.c_bool, duint, C.c_char_p, duint)
DbgMemFindBaseAddr = _fn(_bridge, "DbgMemFindBaseAddr", duint, duint, C.POINTER(duint))
DbgDisasmAt = _fn(_bridge, "DbgDisasmAt", None, duint, C.c_void_p)
DbgGetLabelAt = _fn(_bridge, "DbgGetLabelAt", C.c_bool, duint, C.c_int, C.c_char_p)
DbgSettingsUpdated = _fn(_bridge, "DbgSettingsUpdated", None)
DbgFunctions = _fn(_bridge, "DbgFunctions", C.POINTER(C.c_void_p))
BridgeSettingSetUint = _fn(_bridge, "BridgeSettingSetUint", C.c_bool, C.c_char_p, C.c_char_p, duint)
BridgeSettingGetUint = _fn(_bridge, "BridgeSettingGetUint", C.c_bool, C.c_char_p, C.c_char_p, C.POINTER(duint))
BridgeFree = _fn(_bridge, "BridgeFree", None, C.c_void_p)


def command(text):
    """Run a debugger command on the calling thread; False when it is rejected."""
    return bool(DbgCmdExecDirect(text.encode("utf-8")))


def queue(text):
    """Queue a command on the debugger's command loop (run control)."""
    if not DbgCmdExec(text.encode("utf-8")):
        raise RuntimeError("x64dbg rejected the command: " + text)


def evaluate(expression):
    ok = C.c_bool(False)
    value = DbgEval(expression.encode("utf-8"), C.byref(ok))
    return value if ok.value else None


def read(address, size):
    buffer = C.create_string_buffer(size)
    if not DbgMemRead(address, buffer, size):
        return None
    return buffer.raw


def write(address, data):
    return bool(DbgMemWrite(address, data, len(data)))


class _Instruction(C.Structure):
    _fields_ = [("instruction", C.c_char * 64), ("type", C.c_int), ("argcount", C.c_int),
                ("instr_size", C.c_int), ("rest", C.c_byte * 448)]


def instruction_at(address):
    out = _Instruction()
    DbgDisasmAt(address, C.byref(out))
    return out.instruction.decode("utf-8", "replace"), out.instr_size


def label_at(address):
    buffer = C.create_string_buffer(512)
    return buffer.value.decode("utf-8", "replace") if DbgGetLabelAt(address, 0, buffer) else None


# DBGFUNCTIONS is an append-only table of pointers; only the indices used here.
_ASSEMBLE, _GET_CALL_STACK_EX = 6, 59


def _dbg_function(index, restype, *argtypes):
    return C.CFUNCTYPE(restype, *argtypes)(DbgFunctions()[index])


def assemble(address, text):
    """Encode one instruction for this address without writing it."""
    encode = _dbg_function(_ASSEMBLE, C.c_bool, duint, C.c_void_p, C.POINTER(C.c_int), C.c_char_p, C.c_char_p)
    out = C.create_string_buffer(64)
    size = C.c_int(0)
    error = C.create_string_buffer(512)
    if not encode(address, out, C.byref(size), text.encode("utf-8"), error):
        raise ValueError(error.value.decode("utf-8", "replace") or "assembly failed")
    return out.raw[: size.value]


class _CallStackEntry(C.Structure):
    _fields_ = [("addr", duint), ("from_", duint), ("to", duint), ("comment", C.c_char * 512)]


class _CallStack(C.Structure):
    _fields_ = [("total", C.c_int), ("entries", C.POINTER(_CallStackEntry))]


def call_stack():
    """[(called_from, returns_to)] from the innermost frame outwards."""
    stack = _CallStack()
    # cache=False: the cached walk can still describe an earlier stop.
    _dbg_function(_GET_CALL_STACK_EX, None, C.POINTER(_CallStack), C.c_bool)(C.byref(stack), False)
    rows = [(stack.entries[i].from_, stack.entries[i].to) for i in range(stack.total)]
    if stack.entries:
        BridgeFree(stack.entries)
    return rows


class _ThreadInfo(C.Structure):
    _fields_ = [("ThreadNumber", C.c_int), ("Handle", W.HANDLE), ("ThreadId", W.DWORD),
                ("ThreadStartAddress", duint), ("ThreadLocalBase", duint), ("threadName", C.c_char * 256)]


class _ThreadAllInfo(C.Structure):
    _fields_ = [("BasicInfo", _ThreadInfo), ("ThreadCip", duint), ("SuspendCount", W.DWORD),
                ("Priority", C.c_int), ("WaitReason", C.c_int), ("LastError", W.DWORD),
                ("UserTime", W.FILETIME), ("KernelTime", W.FILETIME), ("CreationTime", W.FILETIME),
                ("Cycles", C.c_ulonglong)]


class _ThreadList(C.Structure):
    _fields_ = [("count", C.c_int), ("list", C.POINTER(_ThreadAllInfo)), ("CurrentThread", C.c_int)]


DbgGetThreadList = _fn(_bridge, "DbgGetThreadList", None, C.POINTER(_ThreadList))


def threads():
    listing = _ThreadList()
    DbgGetThreadList(C.byref(listing))
    rows, active = [], None
    for i in range(listing.count):
        item = listing.list[i]
        rows.append({"id": item.BasicInfo.ThreadId, "start": item.BasicInfo.ThreadStartAddress,
                     "name": item.BasicInfo.threadName.decode("utf-8", "replace"),
                     "cip": item.ThreadCip})
        if i == listing.CurrentThread:
            active = item.BasicInfo.ThreadId
    if listing.list:
        BridgeFree(listing.list)
    return rows, active


class _Breakpoint(C.Structure):
    """BRIDGEBP from bridgemain.h."""
    _fields_ = [("type", C.c_int), ("addr", duint), ("enabled", C.c_bool), ("singleshoot", C.c_bool),
                ("active", C.c_bool), ("name", C.c_char * 256), ("mod", C.c_char * 256), ("slot", C.c_ushort),
                ("typeEx", C.c_ubyte), ("hwSize", C.c_ubyte), ("hitCount", C.c_uint), ("fastResume", C.c_bool),
                ("silent", C.c_bool), ("breakCondition", C.c_char * 256), ("logText", C.c_char * 256),
                ("logCondition", C.c_char * 256), ("commandText", C.c_char * 256),
                ("commandCondition", C.c_char * 256)]


class _BreakpointList(C.Structure):
    _fields_ = [("count", C.c_int), ("bp", C.POINTER(_Breakpoint))]


DbgGetBpList = _fn(_bridge, "DbgGetBpList", C.c_int, C.c_int, C.POINTER(_BreakpointList))


def breakpoints():
    """Every breakpoint x64dbg holds for this target, the user's saved ones included."""
    rows = []
    for kind, bpx_type in (("software", 1), ("hardware", 2), ("memory", 4)):
        listing = _BreakpointList()
        DbgGetBpList(bpx_type, C.byref(listing))
        for i in range(listing.count):
            item = listing.bp[i]
            rows.append({"kind": kind, "address": item.addr, "enabled": bool(item.enabled),
                         "singleshot": bool(item.singleshoot),
                         "name": item.name.decode("utf-8", "replace")})
        if listing.count > 0 and listing.bp:
            BridgeFree(listing.bp)
    return rows


class _ModuleEntry(C.Structure):
    _fields_ = [("dwSize", W.DWORD), ("th32ModuleID", W.DWORD), ("th32ProcessID", W.DWORD),
                ("GlblcntUsage", W.DWORD), ("ProccntUsage", W.DWORD), ("modBaseAddr", C.c_void_p),
                ("modBaseSize", W.DWORD), ("hModule", W.HMODULE), ("szModule", W.WCHAR * 256),
                ("szExePath", W.WCHAR * 260)]


_snapshot = _fn(_k32, "CreateToolhelp32Snapshot", W.HANDLE, W.DWORD, W.DWORD)
_first = _fn(_k32, "Module32FirstW", W.BOOL, W.HANDLE, C.POINTER(_ModuleEntry))
_next = _fn(_k32, "Module32NextW", W.BOOL, W.HANDLE, C.POINTER(_ModuleEntry))
_close = _fn(_k32, "CloseHandle", W.BOOL, W.HANDLE)


def modules(pid):
    handle = _snapshot(0x8 | 0x10, pid)
    if handle in (None, W.HANDLE(-1).value):
        return []
    rows = []
    entry = _ModuleEntry()
    entry.dwSize = C.sizeof(_ModuleEntry)
    more = _first(handle, C.byref(entry))
    while more:
        rows.append({"name": entry.szModule, "base": entry.modBaseAddr or 0,
                     "size": entry.modBaseSize, "path": entry.szExePath})
        more = _next(handle, C.byref(entry))
    _close(handle)
    return rows


# Plugin callbacks (CBTYPE values from _plugins.h).
CB_STOPDEBUG, CB_CREATEPROCESS, CB_EXITPROCESS = 1, 2, 3
CB_SYSTEMBREAKPOINT, CB_EXCEPTION, CB_BREAKPOINT = 6, 10, 11
CB_PAUSEDEBUG, CB_RESUMEDEBUG, CB_STEPPED = 12, 13, 14

_CALLBACK = C.CFUNCTYPE(None, C.c_int, C.c_void_p)
_register = _fn(_dbg, "_plugin_registercallback", None, C.c_int, C.c_int, _CALLBACK)
_keep = []


def on(plugin_handle, kinds, handler):
    """handler(kind) runs on a debugger thread and must not call back into the debugger."""
    def thunk(kind, _info):
        handler(kind)
    callback = _CALLBACK(thunk)
    _keep.append(callback)
    for kind in kinds:
        _register(plugin_handle, kind, callback)

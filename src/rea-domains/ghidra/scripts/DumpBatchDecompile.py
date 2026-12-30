# DumpBatchDecompile.py: Single-import batch decompilation of up to 50 addresses.
# Much faster than invoking analyzeHeadless once per address.
# Args: <addrs_json_path> <out_json_path>
import json
import os
from ghidra.app.decompiler import DecompInterface

args = getScriptArgs()
in_path = args[0]
out_path = args[1]

with open(in_path, "r") as f:
    addrs = json.load(f)

ifc = DecompInterface()
ifc.openProgram(currentProgram)
results = []

for addr_str in addrs:
    try:
        addr = toAddr(addr_str)
        if addr is None:
            results.append({"addr": addr_str, "ok": False, "hata": "invalid address"})
            continue
        func = getFunctionContaining(addr)
        if func is None:
            results.append({"addr": addr_str, "ok": False, "hata": "no function at address"})
            continue
        res = ifc.decompileFunction(func, 30, monitor)
        if res and res.decompileCompleted():
            c_code = res.getDecompiledFunction().getC().replace("\r", "")
            results.append({"addr": addr_str, "ok": True, "kod": (c_code or "")[:8192]})
        else:
            msg = res.getErrorMessage() if res else "decompile failed"
            results.append({"addr": addr_str, "ok": False, "hata": str(msg)})
    except Exception as ex:
        results.append({"addr": addr_str, "ok": False, "hata": str(ex)})

ifc.dispose()
with open(out_path, "w") as f:
    json.dump(results, f)

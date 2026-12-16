# -*- coding: utf-8 -*-
# ApplySignature.py: adreste fonksiyonu yeniden adlandırır, prototipi yorum
# olarak saklar ve (varsa) setPrototype dener. args: <addr> <signature> <cikti.json>
import json
import re

args = getScriptArgs()
if len(args) < 3:
    raise Exception("Kullanim: ApplySignature <addr> <signature> <cikti.json>")
addr_str, signature, cikti = args[0], args[1], args[2]

addr = toAddr(addr_str)
if addr is None:
    raise Exception("Gecersiz adres: " + addr_str)
func = getFunctionContaining(addr) or getFunctionAt(addr)
if func is None:
    raise Exception("Adreste fonksiyon yok: " + addr_str)

m = re.search(r"([A-Za-z_]\w*)\s*\(", signature)
if not m:
    raise Exception("Imzada fonksiyon adi yok: " + signature)
name = m.group(1)

from ghidra.program.model.symbol import SourceType
func.setName(name, SourceType.USER_DEFINED)

applied = {"name": True, "comment": False, "prototype": False}
try:
    func.setComment(signature)
    applied["comment"] = True
except Exception:
    pass
try:
    # Gercek Ghidra API: FunctionSignatureParser + ApplyFunctionSignatureCmd.
    from ghidra.app.util.parser import FunctionSignatureParser
    from ghidra.app.cmd.function import ApplyFunctionSignatureCmd
    parser = FunctionSignatureParser(currentProgram.getDataTypeManager(), None)
    sig_def = parser.parse(func.getSignature(), signature)
    cmd = ApplyFunctionSignatureCmd(func.getEntryPoint(), sig_def, SourceType.USER_DEFINED)
    if cmd.applyTo(currentProgram, monitor):
        applied["prototype"] = True
except Exception:
    pass

sonuc = {
    "ok": True,
    "address": addr_str,
    "name": name,
    "signature": signature,
    "applied": applied,
}
with open(cikti, "w", encoding="utf-8") as fh:
    fh.write(json.dumps(sonuc))

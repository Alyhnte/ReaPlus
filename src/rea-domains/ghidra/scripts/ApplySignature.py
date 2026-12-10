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
    # Ghidra surumune bagli: FunctionSignature nesnesi beklenebilir; dize
    # kabul edilmezse sessizce atla ve durumu durustce raporla.
    if hasattr(func, "setPrototype"):
        func.setPrototype(signature)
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
open(cikti, "w").write(json.dumps(sonuc))

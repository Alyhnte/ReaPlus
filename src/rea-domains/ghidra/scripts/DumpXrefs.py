# -*- coding: utf-8 -*-
# DumpXrefs.py: verilen adrese gelen referansları (thunk takibi + no-return işaretlemesiyle) JSON döker.
# Çalışma: analyzeHeadless ... -postScript DumpXrefs <addr-hex> [<cikti.json>] -scriptPath <bu dizin>
import json

args = getScriptArgs()
if len(args) < 1:
    raise Exception("Kullanim: DumpXrefs <addr-hex> [<cikti.json>]")
addrStr = args[0]
cikti = args[1] if len(args) > 1 else None

addr = toAddr(addrStr)
if addr is None:
    raise Exception("Gecersiz adres: " + addrStr)

fm = currentProgram.getFunctionManager()
sonuc = []
seen = set()

def collect_refs(target_addr, via_thunk=None):
    for ref in getReferencesTo(target_addr):
        from_s = ref.getFromAddress().toString()
        to_s = ref.getToAddress().toString()
        rtype = ref.getReferenceType().toString()
        key = (from_s, to_s, rtype, via_thunk)
        if key in seen:
            continue
        seen.add(key)
        entry = {"from": from_s, "to": to_s, "type": rtype}
        if via_thunk:
            entry["viaThunk"] = via_thunk
        try:
            caller = fm.getFunctionContaining(ref.getFromAddress())
            if caller is not None:
                entry["fromFunction"] = caller.getName()
            callee = fm.getFunctionAt(ref.getToAddress())
            if callee is not None and callee.hasNoReturn():
                entry["targetNoReturn"] = True
        except Exception:
            pass
        sonuc.append(entry)

collect_refs(addr)

# Follow thunk callers pointing to this function (#4891)
try:
    target_fn = fm.getFunctionAt(addr)
    if target_fn is not None:
        thunks = target_fn.getFunctionThunkAddresses(True)
        if thunks is not None:
            for taddr in thunks:
                collect_refs(taddr, via_thunk=taddr.toString())
except Exception:
    pass

metin = json.dumps(sonuc)
if cikti:
    with open(cikti, "w", encoding="utf-8") as fh:
        fh.write(metin)
else:
    print(metin)

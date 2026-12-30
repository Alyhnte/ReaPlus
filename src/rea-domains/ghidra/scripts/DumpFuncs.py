# -*- coding: utf-8 -*-
# DumpFuncs.py: GhidraScript/PyGhidra — programdaki fonksiyonları zenginleştirilmiş JSON döker.
# Çalışma: analyzeHeadless ... -postScript DumpFuncs <cikti.json> -scriptPath <bu dizin>
# Çıktı: [{name, entry, size, callingConvention, parameterListKind, isVarArgs, isThunk, thunkedTarget, isNoReturn, signatureSource, hasUnknownPrefix, parameterCount, parameters}]
import hashlib
import json

args = getScriptArgs()
if len(args) < 1:
    raise Exception("Kullanim: DumpFuncs <cikti.json>")
cikti = args[0]

fm = currentProgram.getFunctionManager()
sonuc = []
it = fm.getFunctions(True)
while it.hasNext():
    f = it.next()
    try:
        cc = f.getCallingConventionName()
    except Exception:
        cc = None
    try:
        is_varargs = bool(f.hasVarArgs())
    except Exception:
        is_varargs = False
    try:
        is_thunk = bool(f.isThunk())
        thunk_target = None
        if is_thunk:
            tf = f.getThunkedFunction(True)
            if tf is not None:
                thunk_target = {"name": tf.getName(), "entry": tf.getEntryPoint().toString()}
    except Exception:
        is_thunk = False
        thunk_target = None
    try:
        is_noreturn = bool(f.hasNoReturn())
    except Exception:
        is_noreturn = False
    try:
        sig_source = str(f.getSignatureSource())
    except Exception:
        sig_source = "DEFAULT"
    params = []
    has_unknown_prefix = False
    try:
        for p in f.getParameters():
            pname = p.getName()
            ptype = str(p.getDataType().getDisplayName())
            pstor = str(p.getVariableStorage())
            if ptype.startswith("undefined") or pname.startswith("param_"):
                has_unknown_prefix = True
            params.append({"name": pname, "type": ptype, "storage": pstor})
    except Exception:
        pass
    # Adresten bağımsız gövde özeti: mnemonic + skaler operandlar (sürüm eşlemesi için).
    govde = []
    try:
        talimatlar = currentProgram.getListing().getInstructions(f.getBody(), True)
        while talimatlar.hasNext():
            ins = talimatlar.next()
            parca = str(ins.getMnemonicString())
            for i in range(ins.getNumOperands()):
                sk = ins.getScalar(i)
                if sk is not None and abs(int(sk.getSignedValue())) < 0x10000:
                    parca += " " + str(int(sk.getSignedValue()))
            govde.append(parca)
    except Exception:
        govde = []
    sonuc.append({
        "name": f.getName(),
        "entry": f.getEntryPoint().toString(),
        "size": int(f.getBody().getNumAddresses()),
        "callingConvention": cc,
        "parameterListKind": "variadic" if is_varargs else "fixed",
        "isVarArgs": is_varargs,
        "isThunk": is_thunk,
        "thunkedTarget": thunk_target,
        "isNoReturn": is_noreturn,
        "signatureSource": sig_source,
        "hasUnknownPrefix": has_unknown_prefix,
        "parameterCount": len(params),
        "parameters": params[:16],
        "hash": hashlib.sha256("\n".join(govde).encode("utf-8")).hexdigest()[:16] if len(govde) >= 4 else None,
    })

with open(cikti, "w", encoding="utf-8") as fh:
    fh.write(json.dumps(sonuc))

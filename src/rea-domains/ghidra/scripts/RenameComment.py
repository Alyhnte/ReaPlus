# -*- coding: utf-8 -*-
# RenameComment.py: adresteki fonksiyona/etikete ad ve yorum yazar.
# args: <girdi.json> <cikti.json>; girdi: {"addr", "name"?, "comment"?}
import json

args = getScriptArgs()
if len(args) < 2:
    raise Exception("Kullanim: RenameComment <girdi.json> <cikti.json>")
girdi_path, cikti = args[0], args[1]
with open(girdi_path, "r", encoding="utf-8") as fh:
    girdi = json.load(fh)

addr_str = girdi["addr"]
addr = toAddr(addr_str)
if addr is None or not currentProgram.getMemory().contains(addr):
    raise Exception("Gecersiz adres: " + addr_str)

from ghidra.program.model.symbol import SourceType

func = getFunctionContaining(addr)
sonuc = {"ok": True, "address": addr_str, "function": None, "renamed": None, "commented": False}
name = girdi.get("name")
comment = girdi.get("comment")
if name:
    if func is not None and func.getEntryPoint() == addr:
        sonuc["renamed"] = {"kind": "function", "old": func.getName(), "new": name}
        func.setName(name, SourceType.USER_DEFINED)
    else:
        sembol = currentProgram.getSymbolTable().getPrimarySymbol(addr)
        eski = sembol.getName() if sembol is not None else None
        if sembol is not None:
            sembol.setName(name, SourceType.USER_DEFINED)
        else:
            currentProgram.getSymbolTable().createLabel(addr, name, SourceType.USER_DEFINED)
        sonuc["renamed"] = {"kind": "label", "old": eski, "new": name}
if comment is not None:
    if func is not None and func.getEntryPoint() == addr:
        func.setComment(comment)
    else:
        from ghidra.program.model.listing import CodeUnit
        currentProgram.getListing().setComment(addr, CodeUnit.PRE_COMMENT, comment)
    sonuc["commented"] = True
if func is not None:
    sonuc["function"] = func.getName()

with open(cikti, "w", encoding="utf-8") as fh:
    fh.write(json.dumps(sonuc))

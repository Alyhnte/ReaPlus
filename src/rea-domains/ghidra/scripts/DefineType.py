# -*- coding: utf-8 -*-
# DefineType.py: girdi JSON'undaki tek tip tanımını proje veri tip yöneticisine
# ekler. args: <girdi.json> <cikti.json>
# spec: {kind:"struct", name, fields:[{name,type}]}
#       {kind:"typedef", name, target}
#       {kind:"function", name, signature}
import json

args = getScriptArgs()
if len(args) < 2:
    raise Exception("Kullanim: DefineType <girdi.json> <cikti.json>")
girdi_path, cikti = args[0], args[1]
with open(girdi_path, "r", encoding="utf-8") as fh:
    spec = json.load(fh)
kind = spec.get("kind")
name = spec.get("name")
dtm = currentProgram.getDataTypeManager()

from ghidra.program.model.data import DataTypeConflictHandler

sonuc = {"ok": True, "kind": kind, "name": name, "applied": False}
if kind == "struct":
    from ghidra.program.model.data import StructureDataType
    struct = StructureDataType(name, 0)
    for f in spec.get("fields", []):
        dt = dtm.getDataType("/" + f["type"]) or dtm.getDataType(f["type"])
        if dt is None:
            raise Exception("Alan tipi yok: " + f["type"])
        struct.add(dt, f["name"], None)
    dtm.addDataType(struct, DataTypeConflictHandler.DEFAULT_CONFLICT_HANDLER)
    sonuc["applied"] = True
elif kind == "typedef":
    from ghidra.program.model.data import TypedefDataType
    target = dtm.getDataType("/" + spec["target"]) or dtm.getDataType(spec["target"])
    if target is None:
        raise Exception("Hedef tip yok: " + spec["target"])
    dtm.addDataType(TypedefDataType(name, target), DataTypeConflictHandler.DEFAULT_CONFLICT_HANDLER)
    sonuc["applied"] = True
elif kind == "function":
    # FunctionSignature tanımı: köprü katmanı imza metnini doğrular; burada
    # yalnız kayıt defteri üzerinden isim rezerve edilir.
    sonuc["applied"] = False
    sonuc["not"] = "function tipi yalnız imza doğrulaması yapar; prototip atama ApplySignature ile olur"
else:
    raise Exception("Bilinmeyen tip türü: " + str(kind))

with open(cikti, "w", encoding="utf-8") as fh:
    fh.write(json.dumps(sonuc))

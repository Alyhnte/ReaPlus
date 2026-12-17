# FindTypeRefs.py — Locate references to a Ghidra data type or struct field
# Usage via analyzeHeadless/pyghidraRun: -postScript FindTypeRefs.py <type_name> <output_json>
import json
import sys

def main():
    args = getScriptArgs()
    if len(args) < 2:
        raise RuntimeError("Usage: FindTypeRefs.py <type_name> <output_json>")
    target_name = args[0]
    out_path = args[1]

    dtm = currentProgram.getDataTypeManager()
    listing = currentProgram.getListing()
    ref_mgr = currentProgram.getReferenceManager()

    matches = []
    # 1) Match defined data items with matching type name
    it = listing.getDefinedData(True)
    while it.hasNext() and len(matches) < 200:
        data = it.next()
        dt = data.getDataType()
        if dt is None:
            continue
        dt_name = dt.getName()
        if target_name.lower() in dt_name.lower():
            addr = data.getAddress()
            refs = []
            for r in ref_mgr.getReferencesTo(addr):
                fn = getFunctionContaining(r.getFromAddress())
                refs.append({
                    "from": str(r.getFromAddress()),
                    "type": str(r.getReferenceType()),
                    "function": fn.getName() if fn else None,
                })
                if len(refs) >= 32:
                    break
            matches.append({
                "kind": "defined_data",
                "data_type": dt_name,
                "address": str(addr),
                "refs": refs,
            })

    # 2) Match function signatures / local variables referencing the type name
    fm = currentProgram.getFunctionManager()
    for fn in fm.getFunctions(True):
        if len(matches) >= 300:
            break
        sig = fn.getSignature().getPrototypeString()
        if target_name.lower() in sig.lower():
            matches.append({
                "kind": "function_signature",
                "function": fn.getName(),
                "entry": str(fn.getEntryPoint()),
                "signature": sig,
            })

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump({"type_name": target_name, "match_count": len(matches), "matches": matches}, f, indent=2)

main()

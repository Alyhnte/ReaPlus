// The bridge runs inside x64dbg; here it runs against a stand-in SDK to check that
// only its own breakpoints are ever deleted (the live test is x64dbg-live.test.mjs).
import { spawnSync } from "node:child_process";
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ROOT } from "./helpers/live-target.mjs";

const SDK = `
import ctypes
X64 = True
duint = ctypes.c_size_t
settings = {"SystemBreakpoint": 1, "TlsCallbacks": 1, "EntryBreakpoint": 0, "AttachBreakpoint": 0}
def BridgeSettingGetUint(section, key, out):
    out._obj.value = settings[key.decode()]
    return True
def BridgeSettingSetUint(section, key, value):
    settings[key.decode()] = value
    return True
def DbgSettingsUpdated():
    pass
CB_STOPDEBUG, CB_CREATEPROCESS, CB_EXITPROCESS = 1, 2, 3
CB_SYSTEMBREAKPOINT, CB_EXCEPTION, CB_BREAKPOINT = 6, 10, 11
CB_PAUSEDEBUG, CB_RESUMEDEBUG, CB_STEPPED = 12, 13, 14
rows = []
kinds = {"bp": "software", "bph": "hardware", "bpm": "memory"}
def command(text):
    verb, _, rest = text.partition(" ")
    args = [a.strip() for a in rest.split(",")]
    if verb in kinds:
        address = int(args[0], 16)
        if any(r["kind"] == kinds[verb] and r["address"] == address for r in rows):
            return False
        rows.append({"kind": kinds[verb], "address": address, "enabled": True, "singleshot": False, "name": ""})
        return True
    named = {"SetBreakpointName": "software", "SetHardwareBreakpointName": "hardware", "SetMemoryBreakpointName": "memory"}
    if verb in named:
        for r in rows:
            if r["kind"] == named[verb] and r["address"] == int(args[0], 16):
                r["name"] = args[1].strip('"')
                return True
        return False
    delete = {"bc": "software", "bphc": "hardware", "bpmc": "memory"}
    if verb in delete:
        assert rest, "a bare " + verb + " deletes the user's breakpoints"
        found = [r for r in rows if r["kind"] == delete[verb] and r["address"] == int(args[0], 16)]
        for r in found:
            rows.remove(r)
        return bool(found)
    return True
def breakpoints():
    return [dict(r) for r in rows]
def evaluate(text):
    return int(text, 16)
def DbgIsDebugging():
    return True
def DbgIsRunning():
    return False
`;

const SCRIPT = `
import json, os, sys, types
sys.path.insert(0, sys.argv[1])
sys.path.append(sys.argv[2])
import x64dbg_bridge_sdk as dbg
import x64dbg_mcp_bridge as bridge
bridge.T = types.SimpleNamespace(breakpoints={})
def add(kind, address, name, enabled=True):
    dbg.rows.append({"kind": kind, "address": address, "enabled": enabled, "singleshot": False, "name": name})
add("software", 0x1000, "")
add("hardware", 0x2000, "mine-by-hand")
add("memory", 0x3000, "")
add("software", 0x4000, "rea:left-behind")
out = {}
bridge.remove_own_breakpoints()
out["start"] = [r["address"] for r in dbg.rows]
out["set_on_user"] = bridge.set_breakpoint({"address": "0x1000"})
try:
    bridge.set_breakpoint({"address": "0x1000", "condition": "1"})
    out["condition_on_user"] = "changed"
except bridge.Failure as error:
    out["condition_on_user"] = str(error)
out["remove_user"] = bridge.remove_breakpoint({"address": "0x1000"})["status"]
bridge.set_breakpoint({"address": "0x5000", "name": "n"})
bridge.set_breakpoint({"address": "0x6000", "type": "hardware_write"})
out["listed"] = bridge.list_breakpoints({})["breakpoints"]
out["names"] = [r["name"] for r in dbg.rows]
bridge.remove_own_breakpoints()
out["end"] = [(r["kind"], r["address"], r["name"]) for r in dbg.rows]
bridge.set_events(1)
bridge.set_events(0)
out["during"] = dict(dbg.settings)
bridge.restore_events()
out["after"] = dict(dbg.settings)
print(json.dumps(out))
`;

const python = ["python", "python3", "py"].find((name) => spawnSync(name, ["-c", "import sys"], { timeout: 15_000 }).status === 0);

describe("x64dbg bridge breakpoint ownership", { skip: python ? false : "needs Python" }, () => {
  it("never deletes or rewrites a breakpoint the user set", () => {
    const dir = mkdtempSync(join(tmpdir(), "rea-bp-"));
    try {
      writeFileSync(join(dir, "x64dbg_bridge_sdk.py"), SDK);
      writeFileSync(join(dir, "run.py"), SCRIPT);
      const run = spawnSync(python, ["-B", join(dir, "run.py"), dir, join(ROOT, "plugin", "x64dbg")], {
        encoding: "utf8",
        timeout: 30_000,
        env: { ...process.env, BRIDGE_PORT: "0", BRIDGE_AUTH_TOKEN: "" },
      });
      assert.equal(run.status, 0, run.stderr);
      const out = JSON.parse(run.stdout);
      assert.deepEqual(out.start, [0x1000, 0x2000, 0x3000]);
      assert.equal(out.set_on_user.owner, "user");
      assert.match(out.condition_on_user, /user already has/);
      assert.equal(out.remove_user, "kept_user_breakpoint");
      assert.equal(out.listed.filter((r) => r.owner === "user").length, 3);
      assert.equal(out.names.includes("rea:n"), true);
      assert.deepEqual(out.end, [["software", 0x1000, ""], ["hardware", 0x2000, "mine-by-hand"], ["memory", 0x3000, ""]]);
      assert.deepEqual(out.during, { SystemBreakpoint: 0, TlsCallbacks: 0, EntryBreakpoint: 0, AttachBreakpoint: 1 });
      assert.deepEqual(out.after, { SystemBreakpoint: 1, TlsCallbacks: 1, EntryBreakpoint: 0, AttachBreakpoint: 0 });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

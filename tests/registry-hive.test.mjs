// Offline hive parsing: autoruns, services, UserAssist and key listing.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_registry_hive_inspect } from "../dist/rea-domains/forensics/registryHive.js";
import { bin, buildHive, dword, sz } from "./helpers/regf-fixture.mjs";

const ua = Buffer.alloc(72);
ua.writeUInt32LE(7, 4);
ua.writeBigUInt64LE(133000000000000000n, 60);
const path = (names, leaf) => names.split("\\").reduceRight((child, name) => ({ keys: { [name]: child } }), leaf);
const merge = (...nodes) => ({ keys: Object.assign({}, ...nodes.map((n) => n.keys)) });

let dir = "";
let file = "";
before(() => {
  dir = mkdtempSync(join(tmpdir(), "rea-hive-"));
  file = join(dir, "test.hiv");
  writeFileSync(file, buildHive(merge(
    path("Software\\Microsoft\\Windows\\CurrentVersion", { keys: {
      Run: { values: { evil: sz("C:\\Temp\\evil.exe") } },
      Explorer: path("UserAssist\\{GUID}\\Count", { values: { "P:\\gbby.rkr": bin(ua) } }),
    } }),
    path("Select", { values: { Current: dword(1) } }),
    path("ControlSet001\\Services\\bad", { values: { ImagePath: sz("system32\\bad.sys"), Start: dword(2), Type: dword(1) } }),
  )));
});
after(() => rmSync(dir, { recursive: true, force: true }));

describe("reaplus_registry_hive_inspect", () => {
  it("extracts Run keys, services and UserAssist", () => {
    const r = reaplus_registry_hive_inspect({ path: file });
    assert.equal(r.ok, true, r.reason);
    assert.deepEqual(r.details.run_keys.map((k) => [k.name, k.command]), [["evil", "C:\\Temp\\evil.exe"]]);
    assert.deepEqual([r.details.services[0].name, r.details.services[0].start], ["bad", "auto"]);
    assert.deepEqual([r.details.user_assist[0].program, r.details.user_assist[0].run_count], ["C:\\tool.exe", 7]);
  });
  it("lists a key and reports missing keys and non-hives", () => {
    const r = reaplus_registry_hive_inspect({ path: file, key: "select" });
    assert.deepEqual(r.details.values, [{ name: "Current", type: "REG_DWORD", data: 1 }]);
    assert.match(reaplus_registry_hive_inspect({ path: file, key: "nope" }).reason, /key not found/);
    assert.equal(reaplus_registry_hive_inspect({ path: join(dir, "missing") }).ok, false);
  });
});

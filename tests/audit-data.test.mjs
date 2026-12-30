// Denetim regresyonları (sqlite, GGUF, web3).
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { mcpBaglan } from "./helpers/mcp.mjs";

let dir, mcp, db;
before(async () => {
  dir = mkdtempSync(join(tmpdir(), "rea-audit-data-"));
  db = join(dir, "a.db");
  const d = new DatabaseSync(db);
  d.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, big INTEGER, s TEXT); INSERT INTO t VALUES(1, 9223372036854775807, 'create')");
  d.close();
  mcp = await mcpBaglan();
});
after(async () => { await mcp?.kapat(); rmSync(dir, { recursive: true, force: true }); });
const cagir = async (ad, args) => { const r = await mcp.cagir(ad, args); assert.equal(r.isError, false, r.metin); return r.govde; };

describe("sqlite", () => {
  it("2^53 üstü tamsayı ve dize içindeki anahtar sözcük", async () => {
    const g = await cagir("reaplus_sqlite_query", { path: db, sql: "SELECT *, 'drop; table' AS x, replace(s,'c','C') AS r FROM t" });
    assert.deepEqual(g.details.rows[0], { id: 1, big: "9223372036854775807", s: "create", x: "drop; table", r: "Create" });
  });
  it("yazma ifadeleri yine reddedilir", async () => {
    for (const sql of ["DELETE FROM t", "SELECT 1; DROP TABLE t", "WITH a AS (SELECT 1) DELETE FROM t", "REPLACE INTO t VALUES(1,2,'')"]) {
      assert.equal((await mcp.cagir("reaplus_sqlite_query", { path: db, sql })).isError, true, sql);
    }
  });
});

describe("model_inspect GGUF", () => {
  it("KV değerleri ve tensör adları", async () => {
    const u32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32LE(v); return b; };
    const u64 = (v) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(v)); return b; };
    const str = (s) => Buffer.concat([u64(Buffer.byteLength(s)), Buffer.from(s)]);
    const f = join(dir, "m.gguf");
    writeFileSync(f, Buffer.concat([
      Buffer.from("GGUF"), u32(3), u64(1), u64(3),
      str("general.architecture"), u32(8), str("llama"),
      str("tokenizer.tokens"), u32(9), u32(8), u64(2), str("a"), str("b"),
      str("llama.block_count"), u32(4), u32(2),
      str("blk.0.weight"), u32(2), u64(4), u64(8), u32(1), u64(0),
    ]));
    const g = await cagir("reaplus_model_inspect", { path: f });
    assert.equal(g.details.metadata["general.architecture"], "llama");
    assert.deepEqual(g.details.metadata["tokenizer.tokens"], { length: 2, first: ["a", "b"] });
    assert.equal(g.details.metadata["llama.block_count"], 2);
    assert.deepEqual(g.details.tensors, [{ name: "blk.0.weight", dims: [4, 8], type: "F16", offset: 0 }]);
    assert.equal(g.details.parse_error, null);
  });
});

describe("web3", () => {
  it("0x öneki olmayan hex kabul edilir", async () => {
    const g = await cagir("reaplus_web3_deep_inspect", { path: "363d3d373d3d3d363d73bebebebebebebebebebebebebebebebebebebebe5af43d82803e903d91602b57fd5bf3" });
    assert.equal(g.details.source_kind, "hex");
    assert.equal(g.details.eip1167_minimal_proxy.detected, true);
  });
});

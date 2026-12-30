// Prefetch (compressed by Windows' own RtlCompressBuffer, XPRESS_HUFF) and LNK parsing.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseShellArtifact, reaplus_prefetch_lnk_inspect } from "../dist/rea-domains/forensics/shellArtifacts.js";

const COMPRESSED = Buffer.from("cnAAAAAAAAAAAAAAAAcABwcAAAAAcAAGd3cAAAAABwBwYGYAYABVZgdQdnZ3AAUAAAAAAAAAAAAAAAAAAHBwBwcHAAAAAAAAAAAAAABwAAAAAAAAAAAABwAAAAAAAAAAAAAAAABwAAAAAAAABwAAAAAAAAAAAAAAAAAAAAAAAAAHAAAAAAAAAAAAAAAAAAAABgAAAAAAAHAFcAAAcAAAcGUAAABwAAAAdQAAAGAAB2AHAAAAAHAAAAAAAAAAAAAAZQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAK+h6E5PeDOUEYgSIuBJV3cUWxOFr43FzMr4kGl2L+c+XIwx+nZrx9W7VKxjxx5yxwfzwTSIOMlTNvhZqdmSppMRKbEjYKJgiTcTJkpjaJZLXbwWrUGkg7mD0ZO0CSMLJCgAUGBEHYAAAA=", "base64");
const PLAIN_SIZE = 430;

function mam() {
  const head = Buffer.alloc(8);
  head.write("MAM\x04", "latin1");
  head.writeUInt32LE(PLAIN_SIZE, 4);
  return Buffer.concat([head, COMPRESSED]);
}

function lnk(target, args) {
  const header = Buffer.alloc(76);
  Buffer.from("4c0000000114020000000000c000000000000046", "hex").copy(header);
  header.writeUInt32LE(0x80 | 0x20 | 0x8, 20);
  const str = (s) => Buffer.concat([Buffer.from([s.length, 0]), Buffer.from(s, "utf16le")]);
  return Buffer.concat([header, str(target), str(args), Buffer.alloc(4)]);
}

describe("reaplus_prefetch_lnk_inspect", () => {
  it("decompresses a MAM Prefetch file", () => {
    const r = parseShellArtifact(mam());
    assert.deepEqual([r.kind, r.compressed, r.version, r.executable, r.run_count, r.hash], ["prefetch", true, 30, "EVIL.EXE", 3, "1A2B3C4D"]);
    assert.equal(r.files[1], "\\VOLUME{1}\\TEMP\\EVIL.DLL");
    assert.equal(r.last_run_times.length, 1);
  });
  it("reads a shell link and a custom jump list, rejects other files", () => {
    const dir = mkdtempSync(join(tmpdir(), "rea-lnk-"));
    try {
      const file = join(dir, "a.lnk");
      writeFileSync(file, lnk("..\\cmd.exe", "/c whoami"));
      const r = reaplus_prefetch_lnk_inspect({ path: file });
      assert.deepEqual([r.ok, r.details.target, r.details.arguments], [true, "..\\cmd.exe", "/c whoami"]);
      const jump = parseShellArtifact(Buffer.concat([Buffer.alloc(16), lnk("a", "1"), Buffer.alloc(8), lnk("b", "2")]));
      assert.deepEqual(jump.links.map((l) => l.target), ["a", "b"]);
      writeFileSync(file, "hello");
      assert.equal(reaplus_prefetch_lnk_inspect({ path: file }).ok, false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

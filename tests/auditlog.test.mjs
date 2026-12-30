// auditd parsing on real-shaped lines: type= comes first on each line.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_auditlog_inspect } from "../dist/rea-domains/artifact/FirmwareImageTools.js";

const LOG = [
  'type=SYSCALL msg=audit(1700000000.123:42): arch=c000003e syscall=59 success=yes ppid=1 pid=900 auid=1000 uid=0 comm="ls" exe="/usr/bin/ls" key="exec"',
  'type=EXECVE msg=audit(1700000000.123:42): argc=2 a0="ls" a1=2F746D702F612062',
  'type=PATH msg=audit(1700000000.123:42): item=0 name="/usr/bin/ls" nametype=NORMAL',
  "type=USER_AUTH msg=audit(1700000001.000:43): pid=901 uid=0 msg='op=PAM:authentication acct=\"root\" exe=\"/usr/sbin/sshd\" res=failed'",
].join("\n");

describe("reaplus_auditlog_inspect", () => {
  it("reads types and groups the records of one event", () => {
    const dir = mkdtempSync(join(tmpdir(), "rea-audit-"));
    try {
      const path = join(dir, "audit.log");
      writeFileSync(path, LOG);
      const d = reaplus_auditlog_inspect(path).details;
      assert.deepEqual(d.types, ["SYSCALL", "EXECVE", "PATH", "USER_AUTH"]);
      assert.equal(d.record_count, 4);
      assert.equal(d.event_count, 2);
      assert.deepEqual(d.syscalls, { 59: 1 });
      assert.equal(d.events[0].exe, "/usr/bin/ls");
      assert.deepEqual(d.events[0].argv, ["ls", "/tmp/a b"]);
      assert.equal(d.events[1].success, "failed");
      assert.equal(d.failed_events, 1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

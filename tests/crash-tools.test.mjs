// crash note parser and crash event tools (audit regressions).
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { reaplus_crash_kayit_parse, reaplus_crash_ozet } from "../dist/rea-domains/crash/RecordedCrash.js";
import { reaplus_crash_append, reaplus_crash_hint, reaplus_crash_timeline } from "../dist/rea-domains/wasm-evm/CrashTimeline.js";

const NOTE = `Exception Type: EXC_BAD_ACCESS (SIGSEGV)
Thread 0 Crashed:
0   app   0x0000000100003f00 main + 16
1   dyld  0x00007fff20300000 start + 1

Thread 0 crashed with X86 Thread State (64-bit):
  rax: 0x0000000000000000`;

describe("recorded crash registers", () => {
  it("keeps only register lines", () => {
    const parsed = reaplus_crash_kayit_parse(NOTE);
    assert.deepEqual(parsed.registerlar, ["rax: 0x0000000000000000"]);
    assert.equal(reaplus_crash_ozet(NOTE).registerSayisi, 1);
  });
  it("counts every register on a line", () => {
    assert.equal(reaplus_crash_ozet("SIGSEGV\n rax: 0x1  rbx: 0x2  rcx: 0x3\n rip = 0x4\n").registerSayisi, 4);
  });
});

describe("crash events", () => {
  const e = (pc, extra = {}) => ({ signal: "SIGSEGV", pc, ...extra });
  it("timeline works without regs and sorts by time", () => {
    const r = reaplus_crash_timeline([e("0x2", { time: 2 }), e("0x1", { time: 1 })]);
    assert.equal(r.ok, true);
    assert.deepEqual(r.details.lines, ["0: [1] SIGSEGV @ 0x1 (0 reg)", "1: [2] SIGSEGV @ 0x2 (0 reg)"]);
    assert.equal(reaplus_crash_timeline([{}]).ok, false);
    assert.equal(reaplus_crash_timeline({}).ok, false);
  });
  it("append returns the list so calls chain", () => {
    const first = reaplus_crash_append([], e("0x1"));
    const second = reaplus_crash_append(first.details.olaylar, e("0x2"));
    assert.equal(second.details.count, 2);
    assert.equal(second.details.olaylar.length, 2);
  });
  it("hints come from the signal and registers, also for one event", () => {
    const r = reaplus_crash_hint([e("0x401000", { regs: { fault: "0x8", rax: "0x4141414141414141" } })]);
    assert.equal(r.ok, true);
    assert.equal(r.details.topN, 1);
    assert.match(r.details.ipuclari.join("\n"), /null pointer dereference/);
    assert.match(r.details.ipuclari.join("\n"), /buffer overflow/);
  });
});

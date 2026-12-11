# G1 — Frida live VM evidence

**Status: PENDING-OPERATOR** (no result recorded yet)

Exit criterion (from `docs/UPSTREAM-PARITY-PLAN.md`): a recorded VM result
attached under `docs/verification/`; no attach on the authoring machine.

## Operator steps

1. Start the sandbox profile for your hypervisor (see `docs/SANDBOX.md`:
   Hyper-V or VirtualBox steps, snapshot before the run, no network unless
   the profile requires it).
2. Inside the VM only, run the live Frida checks against a self-owned
   sample target (never a third-party process you do not own):
   - `session_open` / `debug_open` against the sample,
   - one breakpoint + `debug_continue` + `debug_registers` round trip,
   - `debug_close` / `session_close` with clean teardown.
3. Record in this file: date, VM profile used (hypervisor + snapshot name),
   ReaPlus version (`0.20.0`), the tool calls issued and their outcomes
   (pass/fail per call), and any `secondary_failures` reported.
4. Restore the snapshot after the run.

## Evidence record

_(empty — operator fills this section with the dated VM result)_

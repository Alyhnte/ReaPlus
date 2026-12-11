# External evidence gates (G1-G4)

Status of the four operator-owned evidence gates from
`docs/UPSTREAM-PARITY-PLAN.md`, prepared in WP-34-D. Nothing in this
directory claims a gate result that was not actually produced here.

| Gate | Status | Evidence file |
|---|---|---|
| G1 Frida live VM | PENDING-OPERATOR | [G1-frida-vm.md](G1-frida-vm.md) |
| G2 Self-hosted Windows runner | PENDING-OPERATOR | [G2-windows-runner.md](G2-windows-runner.md) |
| G3 npm Trusted Publisher | PENDING-OPERATOR | [G3-npm-trusted-publisher.md](G3-npm-trusted-publisher.md) |
| G4 Measured tarball hash | MEASURED-LOCAL (re-verify after publish) | [G4-tarball-hash.md](G4-tarball-hash.md) |

Rules:

- A gate closes only when its evidence file records a real, dated result
  (command output, CI run link, or registry proof) — never a placeholder.
- G1 runs only in a VM or dedicated runner; never on the authoring machine
  in a batch (see `docs/SANDBOX.md` for the sandbox profiles).
- Publishing (npm / MCP Registry / GHCR / winget submission) is an operator
  action after WP-34-C's green verification gate; this directory does not
  publish anything.

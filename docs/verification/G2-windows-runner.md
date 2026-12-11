# G2 — Self-hosted Windows runner evidence

**Status: PENDING-OPERATOR** (no result recorded yet)

Exit criterion (from `docs/UPSTREAM-PARITY-PLAN.md`): a green Windows CI job;
Frida stays off that runner until G1 is explicit.

## Operator steps

1. Register the self-hosted Windows runner against the GitHub repository
   (Settings → Actions → Runners) with Node.js >= 20 available.
2. Push or re-run the CI workflow (`.github/workflows/`) on a Windows
   runner label; keep Frida-dependent steps disabled until G1 closes.
3. Record in this file: date, workflow name + run URL/number, runner label,
   ReaPlus version (`0.20.0`), job outcome, and links to the green job logs.

## Evidence record

_(empty — operator fills this section with the dated runner result)_

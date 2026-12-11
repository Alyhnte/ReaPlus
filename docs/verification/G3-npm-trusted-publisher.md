# G3 — npm Trusted Publisher evidence

**Status: PENDING-OPERATOR** (no result recorded yet)

Exit criterion (from `docs/UPSTREAM-PARITY-PLAN.md`): registry setting proof;
`npm publish --provenance` is already configured in `package.json`.

## Operator steps

1. On npmjs.com, open the `rea-plus` package settings → Trusted Publisher
   (GitHub Actions): organization/user `Alyhnte`, repository `ReaPlus`,
   workflow file = the release/publish workflow used for the 0.20.0 publish.
2. Publish `0.20.0` from that workflow with provenance
   (`npm publish --provenance --access public` is already wired); do not
   publish with a long-lived npm token if Trusted Publishing is configured.
3. Record in this file: date, the registry settings screenshot/proof
   reference (package page showing the Trusted Publisher configuration),
   publish workflow run URL, and the published version (`0.20.0`).
4. Immediately after publish, re-verify the G4 hash against the registry
   tarball (see [G4-tarball-hash.md](G4-tarball-hash.md)) and flip the
   README/ROADMAP "publication pending" wording to published.

## Evidence record

_(empty — operator fills this section with the dated registry proof)_

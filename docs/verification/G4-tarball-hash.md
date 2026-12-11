# G4 — Measured tarball hash evidence

**Status: MEASURED-LOCAL** — measured from a local `npm pack` of this tree
pre-publish (WP-34-D, 2026-12-11). **Re-verify against the registry tarball
after the npm publish; the registry tarball is authoritative.** If the
registry hash differs, update `scoop/rea-plus.json` and
`homebrew/rea-plus.rb` to the registry value and amend this file.

Exit criterion (from `docs/UPSTREAM-PARITY-PLAN.md`): real sha256 in
manifests; never a placeholder.

## Measurement record

- Date: 2026-12-11
- Command: `npm run build` then `npm pack` (local, offline; no publish)
- Tarball: `rea-plus-0.20.0.tgz`
- Size: 591556 bytes (npm notice: package size 591.6 kB, unpacked 2.8 MB)
- Files: 394 (`package.json` `files`: `dist/`, `README.md`, `LICENSE`,
  `server.json`, `configs/`)
- npm notice shasum (sha1): `93d36b5ad51dc3007530b192373f5bc1deaadec5`
- **sha256 (carried in manifests):**
  `fcfca313f0437cd330f19218ced0afd8f439ff89abacf487da2fcc07f426acde`
- Filename secret scan: no `.env`/credential/secret/`.pem`/`id_rsa` paths
  in the tarball listing.
- The tarball was deleted after measuring; it is not committed.

## Carriers updated with this hash

- `scoop/rea-plus.json` — `hash` (+ `_hashNotu` recording the local-pack
  measurement and the re-verify instruction)
- `homebrew/rea-plus.rb` — `sha256` (+ adjacent measurement comments)

## Carriers intentionally NOT updated

- `winget/Alyhnte.ReaPlus/0.20.0/Alyhnte.ReaPlus.installer.yaml` —
  `InstallerSha256` stays `bilinmiyor`: its URL is the GitHub tag archive
  (`v0.20.0.tar.gz`), which does not exist until the operator tags/publishes
  the release and cannot be measured offline. Measure it after the tag
  exists, before any `winget submit`.

## Post-publish re-verification (operator)

1. Download the published tarball:
   `https://registry.npmjs.org/rea-plus/-/rea-plus-0.20.0.tgz`
2. `Get-FileHash rea-plus-0.20.0.tgz -Algorithm SHA256` (or `sha256sum`).
3. If it differs from the sha256 above, update the two carriers and this
   file with the registry value and the date; if it matches, append
   "registry-verified <date>" below.

## Registry verification record

_(empty — operator fills this section after the npm publish)_

# ReaPlus — Project Agent Rules (`AGENTS.md`)

## Release Format & Workflow Rule (Mandatory)

Every ReaPlus release (`vX.Y.Z`) MUST follow the **release standard below** and **CI-first publishing workflow**:

### 1. Release Cover Banner
- Generate it with `node scripts/kapak-uret.mjs X.Y.Z "<one plain line>"`: warm paper background, ink-black serif, one rust-orange accent, the product name taken apart into its bytes. 1200x420, saved at `docs/assets/releases/rea-plus-vX.Y.Z-cover.png`.
- Keep it simple. No dark navy, cyan, purple gradients, grids, glows or metric cards (the usual "AI product" look).
- Embed it at the very top of `docs/releases/vX.Y.Z.md`, at reduced width:
  `<p align="center"><img alt="ReaPlus vX.Y.Z" src="https://raw.githubusercontent.com/Alyhnte/ReaPlus/main/docs/assets/releases/rea-plus-vX.Y.Z-cover.png" width="720"></p>`

### 2. Release Notes Structure (`docs/releases/vX.Y.Z.md`)
Keep prose **short, crisp, and scannable** (1 concise sentence per bullet — no walls of text) in this exact order:
1. **Cover image** (`rea-plus-vX.Y.Z-cover.png`).
2. **1-paragraph summary** with exact surface numbers (`tools`, `outputSchema`, `annotations`, `B/tool` avg, `7.3 KB` MoE default).
3. **3–4 punchy top-level impact bullets** with concrete metrics.
4. `---` → **`## Highlights`** split into short numbered subsections (`### 1. ...`, `### 2. ...`) where each tool bullet uses ``- **`tool_name`:** Short, clear 1-sentence description.``
5. `---` → **`## Install / Upgrade`** with `npx -y rea-plus@X.Y.Z`, `setup`, and `docker pull ghcr.io/alyhnte/reaplus:X.Y.Z`.
6. **`## Verification`** with 2 bullets: Node + Rust test pass counts and surface/schema budget numbers.

### 3. Version Sync & Release Gates
Before tagging, synchronize all carriers (`package.json`, `package-lock.json`, `server.json`, `src/server.ts`, `src/facade/createReaPlusServer.ts`, `winget/Alyhnte.ReaPlus/<ver>/`, `scoop/rea-plus.json`, `homebrew/rea-plus.rb`, `sbom.json`, `README.md`, `docs/ROADMAP.md`, `CHANGELOG.md`, `docs/TOOLS.md`, `docs/EXAMPLES.md`, 5-language `docs/i18n/`, `docs/site/`), run `npm run build`, `node scripts/generate-tool-reference.mjs`, `node scripts/site-uret.mjs`, `node scripts/sbom-uret.mjs`, and verify `npm test` + `cargo test` are 100% green.

### 4. CI-First GitHub Release Sequence (Never Duplicate-Create)
- **NEVER** run `gh release create vX.Y.Z` before `.github/workflows/publish.yml` finishes — pushing tag `vX.Y.Z` triggers `publish.yml`, whose `release-artifacts` job creates the release with `sbom.cdx.json` and `X.Y.Z.zip`.
- Correct sequence:
  1. `git push origin main` and `git push origin vX.Y.Z`.
  2. Wait for `publish.yml` (`publish-npm`, `publish-registry`, `release-artifacts`) to pass.
  3. Run `gh release edit vX.Y.Z --title "ReaPlus vX.Y.Z — <Short Title> (<N> Tools)" --notes-file docs/releases/vX.Y.Z.md` to apply the curated title and `v0.21`/`v0.22`-style notes onto the CI-created release.

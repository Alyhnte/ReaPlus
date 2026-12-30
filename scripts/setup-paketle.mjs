// scripts/setup-paketle.mjs: setup sihirbazını tek dosyalık standalone asset'lere
// çevirir (release'e yüklenir). setup.ts yalnız node built-in kullanır, bu yüzden
// derlenmiş dist/cli/setup.js + main çağrısı yeterlidir.
// Koş: npm run build && node scripts/setup-paketle.mjs
// Çıktı: dist-release/setup.mjs + dist-release/setup.ps1
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const kok = dirname(dirname(fileURLToPath(import.meta.url)));
const cikis = join(kok, "dist-release");
mkdirSync(cikis, { recursive: true });

const setupJs = join(kok, "dist", "cli", "setup.js");
if (!existsSync(setupJs)) {
  console.error("dist/cli/setup.js yok: önce npm run build");
  process.exit(1);
}
const surum = JSON.parse(readFileSync(join(kok, "package.json"), "utf8")).version;
const govde = readFileSync(setupJs, "utf8");
const mjs = `#!/usr/bin/env node
// rea-plus setup sihirbazı (standalone release asset'i, v${surum}).
// Kaynak: src/cli/setup.ts. Kullanım: node setup.mjs [--client <id>] [--yes] [--dry-run] [--force] [--update-check|--no-update-check] [--list]
${govde}
const __args = process.argv.slice(2);
runSetupCommand(__args, __args.includes("--json"));
`;
writeFileSync(join(cikis, "setup.mjs"), mjs, "utf8");
const ps1 = `# rea-plus setup (Windows tek-tik, v${surum}).
# Kullanim: .\\setup.ps1 [--client <id>] [--yes] [--dry-run] [--force] [--update-check|--no-update-check] [--list]
# Node.js 26+ gerekir; yoksa ya da eskiyse winget ile kurulur. Yaninda setup.mjs yoksa (irm | iex) release'ten indirir.
$ErrorActionPreference = 'Stop'
$min = 26
function Get-NodeMajor {
  if (-not (Get-Command node -ErrorAction SilentlyContinue)) { return 0 }
  return [int](((& node --version) | Select-Object -First 1) -replace '^v(\\d+).*', '$1')
}
if ((Get-NodeMajor) -lt $min) {
  if (-not (Get-Command winget -ErrorAction SilentlyContinue)) { Write-Error "Node.js $min+ gerekli ve winget yok. https://nodejs.org adresinden kurup yeniden calistirin." }
  Write-Host "Node.js $min+ bulunamadi; winget ile Node.js LTS kuruluyor..."
  $eylem = if (Get-Command node -ErrorAction SilentlyContinue) { 'upgrade' } else { 'install' }
  & winget $eylem -e --id OpenJS.NodeJS.LTS --accept-source-agreements --accept-package-agreements
  if ($LASTEXITCODE -ne 0 -and $eylem -eq 'upgrade') { & winget install -e --id OpenJS.NodeJS.LTS --accept-source-agreements --accept-package-agreements }
  # Bu kabuk eski PATH'i tutar.
  $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User') + ';' + $env:Path
  if ((Get-NodeMajor) -lt $min) { Write-Error "Node.js $min+ kurulamadi. PATH'te eski bir Node olabilir; https://nodejs.org adresinden kurup yeni bir terminalde yeniden calistirin." }
}
$node = (Get-Command node).Source
$mjs = if ($PSCommandPath) { Join-Path (Split-Path -Parent $PSCommandPath) "setup.mjs" }
if (-not $mjs -or -not (Test-Path $mjs)) {
  $mjs = Join-Path ([IO.Path]::GetTempPath()) "rea-plus-setup-${surum}.mjs"
  Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/Alyhnte/ReaPlus/releases/download/v${surum}/setup.mjs" -OutFile $mjs
}
& $node $mjs @args
# iex ile calisirken exit kullanicinin kabugunu kapatir.
if ($PSCommandPath) { exit $LASTEXITCODE }
`;
writeFileSync(join(cikis, "setup.ps1"), ps1, "utf8");
console.log(`setup assetleri yazildi: ${cikis} (setup.mjs + setup.ps1)`);

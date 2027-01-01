<#
.SYNOPSIS
  Builds a signed KeeperPass release: installer, update signature and latest.json.

.EXAMPLE
  .\scripts\release.ps1 -Version 0.2.0 -Notes "Plugins" -Publish

  Builds release\0.2.0\ and, with -Publish, creates the GitHub release v0.2.0 with the
  installer and latest.json (needs the gh CLI, signed in). Installed copies read
  https://github.com/<Repo>/releases/latest/download/latest.json and update themselves.
#>
param(
    [Parameter(Mandatory)] [string] $Version,
    [string] $Repo = "YannickFuereder/KeeperPass",
    [string] $Notes = "",
    [switch] $Publish,
    [string] $KeyPath = "$env:USERPROFILE\.tauri\keeperpass-updater.key"
)

$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$app = Join-Path $root "app"
$tauri = Join-Path $app "src-tauri"
$BaseUrl = "https://github.com/$Repo/releases/download/v$Version"

if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "Version must look like 1.2.3" }
if ($Repo -notmatch '^[\w.-]+/[\w.-]+$' -or $Repo -like "REPLACE_*") { throw "Set -Repo owner/name" }
# Signing key: an already-set TAURI_SIGNING_PRIVATE_KEY wins, otherwise read $KeyPath
$signingKey = if ($env:TAURI_SIGNING_PRIVATE_KEY) { $env:TAURI_SIGNING_PRIVATE_KEY }
              elseif (Test-Path $KeyPath) { Get-Content $KeyPath -Raw }
if (-not $signingKey -or -not $signingKey.Trim()) { throw "Signing key is empty or missing: set TAURI_SIGNING_PRIVATE_KEY or fix $KeyPath" }
$hadKeyEnv = [bool]$env:TAURI_SIGNING_PRIVATE_KEY

# 1. Version
$confPath = Join-Path $tauri "tauri.conf.json"
$conf = Get-Content $confPath -Raw
$conf = $conf -replace '"version":\s*"[^"]*"', "`"version`": `"$Version`""
[IO.File]::WriteAllText($confPath, $conf)

# 2. Engine (single self-contained exe, shipped next to keeperpass.exe)
$pub = Join-Path $env:TEMP "keeperpass-engine-publish"
dotnet publish (Join-Path $root "engine\KeeperPass.Engine\KeeperPass.Engine.csproj") -c Release -o $pub
if ($LASTEXITCODE) { throw "engine publish failed" }
New-Item -ItemType Directory -Force (Join-Path $tauri "binaries") | Out-Null
Copy-Item (Join-Path $pub "keeperpass-engine.exe") (Join-Path $tauri "binaries\keeperpass-engine-x86_64-pc-windows-msvc.exe") -Force

# 3. App + installer + update signature
$env:TAURI_SIGNING_PRIVATE_KEY = $signingKey.Trim()
$env:KEEPERPASS_UPDATE_URL = "https://github.com/$Repo/releases/latest/download/latest.json"
Push-Location $app
try {
    node (Join-Path $PSScriptRoot "tauri-build.cjs") $app
    if ($LASTEXITCODE) { throw "tauri build failed" }
} finally {
    Pop-Location
    if (-not $hadKeyEnv) { Remove-Item Env:TAURI_SIGNING_PRIVATE_KEY -ErrorAction SilentlyContinue }
    Remove-Item Env:KEEPERPASS_UPDATE_URL -ErrorAction SilentlyContinue
}

# 4. Collect files and write the update feed
# Ask cargo: the target dir may come from CARGO_TARGET_DIR or .cargo/config.toml
$target = (cargo metadata --format-version 1 --no-deps --manifest-path (Join-Path $root "Cargo.toml") | ConvertFrom-Json).target_directory
if ($LASTEXITCODE -or -not $target) { throw "could not determine cargo target dir" }
$nsis = Join-Path $target "release\bundle\nsis"
$setup = Get-ChildItem $nsis -Filter "KeeperPass_${Version}_x64-setup.exe" | Select-Object -First 1
if (-not $setup) { throw "installer not found in $nsis" }
$out = Join-Path $root "release\$Version"
New-Item -ItemType Directory -Force $out | Out-Null
Copy-Item $setup.FullName $out -Force

$feed = [ordered]@{
    version   = $Version
    notes     = $Notes
    pub_date  = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    platforms = [ordered]@{
        "windows-x86_64" = [ordered]@{
            signature = (Get-Content "$($setup.FullName).sig" -Raw).Trim()
            url       = "$BaseUrl/$([Uri]::EscapeDataString($setup.Name))"
        }
    }
}
[IO.File]::WriteAllText((Join-Path $out "latest.json"), ($feed | ConvertTo-Json -Depth 5))

if ($Publish) {
    gh release create "v$Version" (Join-Path $out $setup.Name) (Join-Path $out "latest.json") --repo $Repo --title "KeeperPass $Version" --notes $(if ($Notes) { $Notes } else { "KeeperPass $Version" })
    if ($LASTEXITCODE) { throw "gh release create failed" }
    Write-Host "Published https://github.com/$Repo/releases/tag/v$Version"
} else {
    Write-Host "Release $Version is in $out. Run again with -Publish, or attach both files to the GitHub release v$Version."
}

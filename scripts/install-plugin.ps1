<#
.SYNOPSIS
  Builds a plugin from plugins\<Name> and installs it into the KeeperPass plugin folder.

.EXAMPLE
  .\scripts\install-plugin.ps1 ssh-agent

  Copies plugin.toml and the release exe to %APPDATA%\KeeperPass\plugins\ssh-agent\. Then, in
  KeeperPass: Plugins > "Allow trusted scripts" on, and "Approve" the plugin. Every rebuild
  changes its hash, so it needs a new approval. Lock the vault first when reinstalling: a
  running service plugin keeps its exe open.
#>
param([Parameter(Mandatory)] [string] $Name)

$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$src = Join-Path $root "plugins\$Name"
$manifest = Join-Path $src "plugin.toml"
if (-not (Test-Path $manifest)) { throw "No plugin at $src" }

$package = (Get-Content (Join-Path $src "Cargo.toml") | Select-String '^name\s*=\s*"([^"]+)"').Matches[0].Groups[1].Value
$entry = (Get-Content $manifest | Select-String '^entry\s*=\s*"([^"]+)"').Matches[0].Groups[1].Value

cargo build --release -p $package --manifest-path (Join-Path $root "Cargo.toml")
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
$target = (cargo metadata --format-version 1 --no-deps --manifest-path (Join-Path $root "Cargo.toml") | ConvertFrom-Json).target_directory
$exe = Join-Path $target "release\$package.exe"

$dest = Join-Path $env:APPDATA "KeeperPass\plugins\$Name"
New-Item -ItemType Directory -Force $dest | Out-Null
Copy-Item $manifest (Join-Path $dest "plugin.toml") -Force
try {
    Copy-Item $exe (Join-Path $dest $entry) -Force
} catch {
    throw "Cannot replace $entry; it is probably running. Lock KeeperPass and try again."
}
Write-Host "Installed $Name to $dest. In KeeperPass: Plugins > Reload, allow trusted scripts, then Approve."

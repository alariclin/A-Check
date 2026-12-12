# Build acheck-rs.exe (shipped as acheck.exe) (MSVC x64/arm64, static CRT) + run.bat bundle.
# Static CRT via RUSTFLAGS -C target-feature=+crt-static (also pinned in
# packaging/ci/config.toml snippet for the repo .cargo/config.toml).
# Fails closed if the exe still imports VCRUNTIME/MSVCP (dumpbin check).
param(
    [string]$Version = $(throw "set -Version x.y.z"),
    [string]$CrateDir = (Join-Path $PSScriptRoot "..\..\.."),
    [switch]$AllowNoManifest,
    [string]$BinName = "acheck-rs",
    [string]$Out = (Join-Path $PSScriptRoot "dist"),
    [string]$Target = "x86_64-pc-windows-msvc"
)
$ErrorActionPreference = "Stop"
if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "bad -Version $Version (want x.y.z)" }
# Static CRT pinned in rust/.cargo/config.toml (crt-static).
Push-Location $CrateDir
try {
    cargo build --release --locked -p acheck-rs --target $Target
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
} finally { Pop-Location }

$exe = Join-Path $CrateDir "target\$Target\release\$BinName.exe"
if (-not (Test-Path $exe)) { throw "missing $exe" }

# Embed UTF-8 manifest (Windows SDK mt.exe). Fail closed like the
# dumpbin gate below: without the manifest the exe loses the UTF-8
# code page declaration, a functional downgrade, not a cosmetic one.
# -AllowNoManifest is the explicit escape hatch for SDK-less hosts.
$mt = Get-Command mt.exe -ErrorAction SilentlyContinue
if ($mt) {
    & $mt.Source -manifest (Join-Path $PSScriptRoot "acheck.exe.manifest") `
        -outputresource:"$exe;#1"
    if ($LASTEXITCODE -ne 0) { throw "mt.exe manifest embed failed" }
} elseif ($AllowNoManifest) {
    Write-Warning "mt.exe not found and -AllowNoManifest set: UTF-8 manifest NOT embedded"
} else {
    throw "mt.exe not found: UTF-8 manifest cannot be embedded, refusing to package (pass -AllowNoManifest to override)"
}

# Static-CRT gate: no VCRUNTIME140/MSVCP140 imports allowed.
# Fail closed (Neon5 A7): a missing dumpbin.exe means the gate
# cannot run, so the bundle must not ship unverified -- the old
# Write-Warning path packaged it anyway. Install the MSVC tools
# (dumpbin ships with them) or put dumpbin.exe on PATH.
$dumpbin = Get-Command dumpbin.exe -ErrorAction SilentlyContinue
if (-not $dumpbin) {
    throw "dumpbin.exe not found: static CRT gate cannot run, refusing to package unverified exe"
}
$deps = & $dumpbin.Source /dependents $exe | Out-String
if ($LASTEXITCODE -ne 0) { throw "dumpbin /dependents failed (rc=$LASTEXITCODE)" }
if ($deps -match "VCRUNTIME|MSVCP") {
    throw "dynamic CRT import found, static CRT gate failed:`n$deps"
}
Write-Host "static CRT gate: OK"

$arch = if ($Target -like "aarch64*") { "windows-arm64" } else { "windows" }
$bundle = Join-Path $Out "A-Check-$Version-$arch"
New-Item -ItemType Directory -Force $bundle | Out-Null
Copy-Item $exe (Join-Path $bundle "acheck.exe") -Force
Copy-Item (Join-Path $PSScriptRoot "run.bat") $bundle -Force
# run.bat must stay CRLF (baseline CI gate); normalize on copy.
$bat = Join-Path $bundle "run.bat"
$text = [IO.File]::ReadAllText($bat) -replace "`r`n", "`n" -replace "`n", "`r`n"
[IO.File]::WriteAllText($bat, $text, [Text.UTF8Encoding]::new($false))
Compress-Archive -Path "$bundle\*" -DestinationPath "$bundle.zip" -Force
Write-Host "built: $bundle.zip"

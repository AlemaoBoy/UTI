# Compila o oni v1 no Windows (alvo stable-x86_64-pc-windows-gnu).
# Uso: .\v1\build.ps1 [-Release]
param([switch]$Release)

$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
$binutils = Join-Path $env:USERPROFILE ".local\oni-mingw-binutils\mingw64\bin"
$selfContained = Join-Path $env:USERPROFILE ".rustup\toolchains\stable-x86_64-pc-windows-gnu\lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained"

$paths = @($cargoBin, $binutils, $selfContained) | Where-Object { Test-Path $_ }
$env:Path = ($paths -join ";") + ";" + $env:Path

if (-not (Test-Path (Join-Path $binutils "as.exe"))) {
    Write-Warning "as.exe nao encontrado em $binutils; o link pode falhar (dlltool precisa do assembler no PATH)."
}

$manifest = Join-Path $PSScriptRoot "Cargo.toml"
$buildArgs = @("build", "--manifest-path", $manifest)
if ($Release) { $buildArgs += "--release" }

& cargo @buildArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$profile = if ($Release) { "release" } else { "debug" }
$exe = Join-Path $PSScriptRoot "target\$profile\oni-v1.exe"
Write-Host "built: $exe"
